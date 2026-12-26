# -*- coding: utf-8 -*-
"""Cliente: recebe o pedido do boot, confere hardware e roteador e libera.
Na liberação automática guarda uma chave própria, nunca a senha do LUKS.
Um registro por servidor. Hardware diferente: o administrador tem 1 minuto
para confirmar que foi ele; senão a identidade é apagada.

Guardiões: outros servidores seus podem liberar o disco quando este cliente
não responde. O servidor usa uma cópia deste arquivo (verificador.py) para
fazer as mesmas conferências."""
import os
import json
import time
import struct
import zlib
import ctypes
import ctypes.util
import hashlib
import hmac
import threading

from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

P = ctypes.c_void_p
U8 = ctypes.c_char_p
CB = ctypes.CFUNCTYPE(None, P, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint8),
                      ctypes.c_size_t, P)
PRAZO_CONFIRMAR = 60          # segundos
PCRS = (0, 2, 4, 7, 8, 9)
def conferir_prova(d, ak_pem):
    """Confere a assinatura do TPM. -> PCRs assinados. Levanta erro se falsa."""
    eph, p = d[1:33], 33
    partes = []
    for _ in range(2):
        n = int.from_bytes(d[p:p + 2], 'big')
        partes.append(d[p + 2:p + 2 + n])
        p += 2 + n
    q, sig, pcrs = partes[0], partes[1], d[p:]
    ak = ser.load_pem_public_key(ak_pem.encode())
    ak.verify(sig, q, ec.ECDSA(hashes.SHA256()))
    # 6 PCRs: 32 bytes cada (SHA-256, 000b) ou 20 (SHA-1, 0004)
    tam, alg = (20, b'\x00\x04') if len(pcrs) == 120 else (32, b'\x00\x0b')
    if q[:6] != b'\xffTCG\x80\x18' or len(pcrs) != 6 * tam:
        raise ValueError('prova inválida')
    p = 6 + 2 + int.from_bytes(q[6:8], 'big')
    n = int.from_bytes(q[p:p + 2], 'big')
    if q[p + 2:p + 2 + n] != eph:
        raise ValueError('prova de outro boot')
    p += 2 + n + 17 + 8
    mascara = sum(1 << x for x in PCRS).to_bytes(3, 'little')
    sel = (1).to_bytes(4, 'big') + alg + b'\x03' + mascara
    if q[p:p + len(sel)] != sel:
        raise ValueError('PCRs errados na prova')
    p += len(sel)
    if q[p + 2:] != hashlib.sha256(pcrs).digest():
        raise ValueError('valores não conferem com a assinatura')
    return {str(x): pcrs[i * tam:i * tam + tam].hex()
            for i, x in enumerate(PCRS)}


TAM = {0x4: 20, 0xB: 32, 0xC: 48, 0xD: 64, 0x12: 32}


def _sha(b):
    return hashlib.sha256(b).hexdigest()


# iguais a servidor/modulos/tpm_medido.py
def banco_do_registro(dados):
    """'sha256' quando o registro tem SHA-256; senão 'sha1'."""
    if dados[32:48] == b'Spec ID Event03\0' and len(dados) >= 60:
        for i in range(min(struct.unpack_from('<I', dados, 56)[0], 8)):
            if (len(dados) >= 64 + 4 * i and
                    struct.unpack_from('<H', dados, 60 + 4 * i)[0] == 0xB):
                return 'sha256'
    return 'sha1'


def ler_eventos(dados, banco='sha256'):
    """Registro TCG -> (eventos [(pcr, tipo, resumo, dado)], localidade)."""
    novo = dados[32:48] == b'Spec ID Event03\0'
    if not novo and banco != 'sha1':
        raise RuntimeError('o registro do TPM não usa SHA-256')
    quero = 0x4 if banco == 'sha1' else 0xB
    # no formato novo pula o cabeçalho (que é um evento no formato antigo)
    pos = 32 + struct.unpack_from('<I', dados, 28)[0] if novo else 0
    eventos, local = [], 0
    while pos + (12 if novo else 32) <= len(dados):
        dig = b''
        if novo:
            pcr, tipo, qtd = struct.unpack_from('<III', dados, pos)
            pos += 12
            if pcr == 0xFFFFFFFF:
                break
            for _ in range(qtd):
                alg = struct.unpack_from('<H', dados, pos)[0]
                pos += 2
                if alg == quero:
                    dig = dados[pos:pos + TAM[alg]]
                pos += TAM[alg]
        else:
            pcr, tipo = struct.unpack_from('<II', dados, pos)
            if pcr == 0xFFFFFFFF:
                break
            dig = dados[pos + 8:pos + 28]
            pos += 28
        tam = struct.unpack_from('<I', dados, pos)[0]
        pos += 4
        ev = dados[pos:pos + tam]
        pos += tam
        if tipo == 3:                          # EV_NO_ACTION: não estende
            if ev.startswith(b'StartupLocality\0') and len(ev) > 16:
                local = ev[16]
            continue
        if not dig:
            raise RuntimeError('o registro do TPM não usa ' + banco)
        eventos.append((pcr, tipo, dig.hex(), ev))
    return eventos, local


def avaliar(pol, log, pcrs):
    """None = boot aprovado; senão o motivo. pcrs: {'0': hex, ...} vindos da
    assinatura do TPM. O registro (log) vem do boot: só vale o que fecha a
    conta com os PCRs assinados. O código deste trecho também está no cliente
    (desbloqueio_boot.py): mantenha os dois iguais."""
    nomes_pcr = {'0': 'firmware (BIOS)', '2': 'placas/firmware extra',
                 '7': 'Secure Boot'}
    for n, rot in nomes_pcr.items():
        if pcrs.get(n) != pol['pcr'].get(n):
            return 'mudou: ' + rot
    banco = pol.get('alg', 'sha256')
    if banco not in ('sha1', 'sha256'):
        return 'política inválida'
    H = getattr(hashlib, banco)
    try:
        eventos = ler_eventos(log, banco)[0]
        v = {n: bytes(H().digest_size) for n in (4, 8, 9)}
        kernel = False
        for pcr, _, dig, ev in eventos:
            if pcr not in v:
                continue
            v[pcr] = H(v[pcr] + bytes.fromhex(dig)).digest()
            if pcr == 4 and dig not in pol['p4']:
                return 'programa de partida não aprovado'
            if pcr == 9 and dig not in pol['p9']:
                return ('arquivo não aprovado carregado no boot ('
                        + ev[-40:].decode('ascii', 'ignore').strip('\0') + ')')
            if pcr == 8:
                for pre in (b'grub_cmd: ', b'kernel_cmdline: '):
                    if ev.startswith(pre):
                        corpo = ev[len(pre):].rstrip(b'\0')
                        break
                else:
                    return 'comando do GRUB desconhecido'
                if H(corpo).hexdigest() != dig:
                    return 'registro do boot adulterado'
                if pre == b'kernel_cmdline: ':
                    if dig not in pol['p8']:
                        return 'parâmetros do kernel não aprovados'
                    kernel = True
                    continue
                t = corpo.split()
                nome = t[0].decode('utf-8', 'replace') if t else ''
                if '=' in nome:          # atribuição: variavel=valor
                    nome = nome.split('=')[0] + '='
                if nome in ('linux', 'linuxefi'):
                    if H(corpo[len(t[0]):].lstrip()).hexdigest() not in pol['p8']:
                        return 'parâmetros do kernel não aprovados'
                elif nome not in pol['nomes']:
                    return 'comando do GRUB não aprovado: ' + nome[:30]
        for n in v:
            if v[n].hex() != pcrs.get(str(n)):
                return 'o registro do boot não confere com o TPM'
        if not kernel:
            return 'o boot não registrou o kernel carregado'
    except Exception:
        return 'registro do boot inválido'
    return None


def _lib():
    for n in (ctypes.util.find_library('toxcore'), 'libtoxcore.so.2',
              'libtoxcore.so', 'toxcore.dll',
              os.path.join(os.path.dirname(__file__), 'toxcore.dll')):
        if not n:
            continue
        try:
            L = ctypes.CDLL(n)
        except OSError:
            continue
        for nome, res, args in (
                ('tox_options_new', P, [P]),
                ('tox_options_set_ipv6_enabled', None, [P, ctypes.c_bool]),
                ('tox_options_set_savedata_type', None, [P, ctypes.c_int]),
                ('tox_options_set_savedata_data', None,
                 [P, U8, ctypes.c_size_t]),
                ('tox_new', P, [P, P]), ('tox_kill', None, [P]),
                ('tox_bootstrap', ctypes.c_bool,
                 [P, U8, ctypes.c_uint16, U8, P]),
                ('tox_add_tcp_relay', ctypes.c_bool,
                 [P, U8, ctypes.c_uint16, U8, P]),
                ('tox_friend_add_norequest', ctypes.c_uint32, [P, U8, P]),
                ('tox_friend_delete', ctypes.c_bool, [P, ctypes.c_uint32, P]),
                ('tox_friend_send_lossless_packet', ctypes.c_bool,
                 [P, ctypes.c_uint32, U8, ctypes.c_size_t, P]),
                ('tox_callback_friend_lossless_packet', None, [P, CB]),
                ('tox_iterate', None, [P, P]),
                ('tox_self_get_connection_status', ctypes.c_int, [P]),
                ('tox_friend_get_connection_status', ctypes.c_int,
                 [P, ctypes.c_uint32, P]),
                ('tox_iteration_interval', ctypes.c_uint32, [P])):
            f = getattr(L, nome)
            f.restype, f.argtypes = res, args
        return L
    raise RuntimeError('libtoxcore não encontrada')


def _sk(b):
    return X25519PrivateKey.from_private_bytes(b)


def pub(b):
    return _sk(b).public_key().public_bytes(ser.Encoding.Raw,
                                            ser.PublicFormat.Raw)


def _dh(sk, pk):
    s = _sk(sk).exchange(X25519PublicKey.from_public_bytes(pk))
    return hashlib.blake2b(s, digest_size=32).digest()


class No:
    """Um nó Tox só para o boot de um servidor."""

    def __init__(self, reg, nos, salvar=lambda: None, avisar=lambda t: None):
        self.reg, self.nos, self.salvar = reg, nos, salvar
        self.avisar = avisar
        self.hw_ok = self.rede_ok = False
        self.feito, self.tentativas = None, []
        self.pedido = None          # (eph_pk, quando)
        self.liberado = 0
        self.enviado = None         # pedido que já recebeu resposta
        self.prova = None           # (efêmera, PCRs diferentes)
        self.resumo = None          # (efêmera, hash do /boot)
        self.log = None             # (efêmera, registro do boot)
        self.pedacos = (None, {})   # recebimento em andamento
        self.veredito = (None, None)
        self.avisado = None
        self.vivo = True
        self.rede = self.par = 0
        self.lock = threading.RLock()
        if reg.get('bloqueado'):     # violado: não volta ao Tox
            self.vivo = False
            return
        if self.vencido():           # o cliente fechou sem responder
            self.violar('sem confirmação em 1 minuto')
            return
        self.L = _lib()
        o = self.L.tox_options_new(None)
        self.L.tox_options_set_ipv6_enabled(o, False)
        self.L.tox_options_set_savedata_type(o, 2)      # SECRET_KEY
        # o toxcore guarda só o PONTEIRO: o buffer precisa continuar vivo
        self._sk = ctypes.create_string_buffer(
            bytes.fromhex(reg['tox_sk']), 32)
        self.L.tox_options_set_savedata_data(o, self._sk, 32)
        self.t = self.L.tox_new(o, None)
        if not self.t:
            raise RuntimeError('tox_new falhou')
        self._cb = CB(self._recebido)
        self.L.tox_callback_friend_lossless_packet(self.t, self._cb)
        self.amigo = self.L.tox_friend_add_norequest(
            self.t, bytes.fromhex(reg['srv_tox']), None)
        threading.Thread(target=self._loop, daemon=True).start()

    def _recebido(self, t, f, dados, n, u):
        d = ctypes.string_at(dados, n)
        if self.reg.get('bloqueado'):
            return
        if n == 137 and d[0] == 164:
            k = _dh(bytes.fromhex(self.reg['l2_sk']),
                    bytes.fromhex(self.reg['srv_l2']))
            if hashlib.blake2b(d[1:105], key=k, digest_size=32).digest() != d[105:]:
                return
            self.resumo = (d[1:33], d[33:65].hex())
            self._conferir_selo(d[33:65], d[65:105])
        elif 37 < n <= 1237 and d[0] == 165 and self.reg.get('ak'):
            self._pedaco(d)
        elif 300 < n <= 1200 and d[0] == 163 and self.reg.get('ak'):
            try:
                self.prova = (d[1:33], conferir_prova(d, self.reg['ak']))
            except Exception:
                pass                # prova falsa vale como sem prova
        elif n == 129 and d[0] == 160:
            k = _dh(bytes.fromhex(self.reg['l2_sk']),
                    bytes.fromhex(self.reg['srv_l2']))
            tag = hashlib.blake2b(d[1:97], key=k, digest_size=32).digest()
            if tag == d[97:]:
                self.hw_ok = d[33:65].hex() == self.reg.get('hw')
                self.rede_ok = (any(d[65:97])
                                and d[65:97].hex() == self.reg.get('rede'))
                self.pedido = (d[1:33], time.time())
                self.conferir_hardware(d[33:65].hex(), d[65:97].hex())
        elif d == b'\xa2':
            self.pedido, self.liberado = None, time.time()

    def conferir_hardware(self, hw, rede):
        c = self.reg.get('confirmar')
        if hw == self.reg.get('hw'):
            if c:
                self.reg.pop('confirmar')
                self.anotar('hardware original voltou')
            return
        if not c:
            self.reg['confirmar'] = {'hw': hw, 'rede': rede,
                                     'ate': time.time() + PRAZO_CONFIRMAR}
            self.anotar('HARDWARE DIFERENTE: aguardando o administrador')
            self.avisar('HARDWARE DO SERVIDOR MUDOU. Você tem 1 minuto para '
                        'confirmar na janela do RRFS, senão será bloqueado.')
        elif c['hw'] != hw:
            self.violar('hardware mudou de novo durante a confirmação')

    def prazo(self):
        c = self.reg.get('confirmar')
        return max(0, int(c['ate'] - time.time())) if c else None

    def vencido(self):
        c = self.reg.get('confirmar')
        return bool(c) and time.time() > c['ate']

    def confirmar(self, fui_eu, senha=''):
        with self.lock:
            c = self.reg.get('confirmar')
            if not c or self.reg.get('bloqueado'):
                return 'Não há confirmação pendente.'
            if not fui_eu:
                self.violar('o administrador informou que não foi ele')
                return ''
            if self.vencido():
                self.violar('sem confirmação em 1 minuto')
                return 'O prazo acabou: servidor bloqueado.'
            # hardware novo: a chave guardada NUNCA é enviada sozinha
            if not senha:
                return 'Digite a senha do LUKS.'
            del self.reg['confirmar']
            # outro computador tem outro TPM: sem prova possível
            erro = self.liberar(senha, troca_hw=True)
            if erro:
                self.reg['confirmar'] = c
                return erro
            self.reg.update(hw=c['hw'], rede=c['rede'])
            if self.reg.pop('ak', None):
                self.reg.pop('pol', None)
                self.reg.pop('chave', None)
                self.anotar('TPM antigo descartado: Desative e Ative de novo')
            self.hw_ok = True
            self.anotar('administrador confirmou a troca de hardware')
            return ''

    def _pedaco(self, d):
        """Junta o registro do boot + política (vêm em pedaços)."""
        eph, i = d[1:33], int.from_bytes(d[33:35], 'big')
        total = int.from_bytes(d[35:37], 'big')
        if not 0 <= i < total <= 300 or (self.log and self.log[0] == eph):
            return
        if self.pedacos[0] != eph:
            self.pedacos = (eph, {})
        self.pedacos[1][i] = d[37:]
        if len(self.pedacos[1]) < total:
            return
        b = b''.join(self.pedacos[1][k] for k in range(total))
        self.pedacos = (None, {})
        n = int.from_bytes(b[:4], 'big')
        self._conferir_politica(b[4:4 + n])
        self.log = (eph, b[4 + n:])
        self.veredito = (None, None)

    def _conferir_politica(self, arq):
        """Política criada pelo servidor ligado, numa atualização feita com
        este cliente desligado. Só vale assinada e mais nova."""
        try:
            chave = bytes.fromhex(self.reg.get('boot_k', ''))
            mac, corpo = arq[:32], arq[32:]
            n = int.from_bytes(corpo[:8], 'big')
            if len(chave) != 32 or n <= self.reg.get('pol_n', 0):
                return
            certo = hashlib.blake2b(corpo, key=chave, digest_size=32).digest()
            if not hmac.compare_digest(certo, mac):
                return
            pol = json.loads(zlib.decompress(corpo[8:]))
            self.reg.update(pol=pol, pol_n=n)
            if self.salvar:
                self.salvar()
        except Exception:
            pass

    def _conferir_selo(self, h, selo):
        """Atualização legítima feita com este cliente desligado: o selo foi
        criado pelo servidor ligado (chave no disco criptografado)."""
        try:
            chave = bytes.fromhex(self.reg.get('boot_k', ''))
        except ValueError:
            return
        n = int.from_bytes(selo[:8], 'big')
        if len(chave) != 32 or n <= self.reg.get('boot_n', 0):
            return
        mac = hashlib.blake2b(selo[:8] + h, key=chave, digest_size=32).digest()
        if hmac.compare_digest(mac, selo[8:]):
            self.reg.update(boot=h.hex(), boot_n=n)
            if self.salvar:
                self.salvar()

    def boot_violado(self):
        """Arquivos do /boot diferentes dos aprovados: NUNCA libera."""
        if not self.reg.get('boot'):
            return None
        if not (self.pedido and self.resumo
                and self.resumo[0] == self.pedido[0]):
            return 'o boot não enviou o resumo do /boot'
        if self.resumo[1] != self.reg['boot']:
            return 'arquivos do /boot foram alterados'
        return None

    def boot_diferente(self):
        """None = íntegro (ou sem TPM); senão o motivo para não confiar."""
        if not self.reg.get('ak'):
            return None
        eph = self.pedido[0] if self.pedido else None
        if not (eph and self.prova and self.prova[0] == eph):
            return 'o servidor não apresentou a prova do TPM'
        if not (self.log and self.log[0] == eph):
            return 'o registro do boot ainda não chegou'
        if not self.reg.get('pol'):
            return 'não há política aprovada (Desative e Ative de novo)'
        chave = (eph, self.reg.get('pol_n'), len(self.reg['pol'].get('p9', ())))
        if self.veredito[0] != chave:
            self.veredito = (chave, avaliar(self.reg['pol'], self.log[1],
                                            self.prova[1]))
        return self.veredito[1]

    def anotar(self, texto):
        h = self.reg.setdefault('historico', [])
        h.append(time.strftime('%d/%m %H:%M ') + texto)
        del h[:-10]
        self.salvar()

    def violar(self, motivo):
        """Apaga identidade e chave: nada mais é enviado a este boot."""
        for k in ('tox_sk', 'l2_sk', 'srv_tox', 'srv_l2', 'chave', 'trocar', 'usado',
                  'hw', 'rede', 'confirmar', 'ak', 'pol', 'pol_n', 'boot',
                  'boot_k', 'boot_n'):
            self.reg.pop(k, None)
        self.reg['bloqueado'] = True
        self.pedido, self.vivo = None, False
        self.anotar(f'VIOLAÇÃO ({motivo}): identidade apagada')

    def auto(self):
        """Libera sozinho só se hardware E roteador conferirem."""
        chave = self.reg.get('chave')
        if not (chave and self.esperando() and self.pedido[0] != self.feito):
            return
        violado = self.boot_violado()
        ruim = violado or self.boot_diferente()
        if ruim:                    # a chave guardada NÃO sai
            eph = self.pedido[0]
            if violado:
                visto = bool(self.resumo and self.resumo[0] == eph)
            else:                   # espera a prova e o registro chegarem
                visto = bool(self.prova and self.prova[0] == eph
                             and self.log and self.log[0] == eph)
            if visto and self.avisado != eph:
                self.avisado = eph
                self.anotar('BOOT ALTERADO, não liberado (' + ruim + ')')
                self.avisar('BOOT DO SERVIDOR ALTERADO (' + ruim + '). Se '
                            'você não atualizou o sistema, NÃO libere.')
            return
        self.feito = self.pedido[0]
        if self.reg.get('bloqueado'):
            return
        if not self.hw_ok or self.reg.get('confirmar'):
            return                  # espera a resposta do administrador
        if self.reg.get('usado'):
            self.anotar('RECUSADO: identidade de boot já usada (possível cópia)')
            return
        if not self.rede_ok:
            self.anotar('RECUSADO: rede diferente')
            return
        agora = time.time()
        self.tentativas = [t for t in self.tentativas if agora - t < 600]
        if len(self.tentativas) >= 3:
            self.anotar('automático pausado: pedidos repetidos')
            return
        self.tentativas.append(agora)
        if not self.liberar(chave):
            self.anotar('liberado automaticamente')

    def _loop(self):
        ult = 0
        while self.vivo:
            with self.lock:
                if time.time() - ult > 60:
                    for n in self.nos():
                        try:
                            h = n['ip'].encode()
                            k = bytes.fromhex(n['chave_publica'])
                            self.L.tox_bootstrap(self.t, h, int(n['porta']),
                                                 k, None)
                            self.L.tox_add_tcp_relay(self.t, h, int(
                                (n.get('tcp_ports') or [n['porta']])[0]),
                                k, None)
                        except (KeyError, ValueError):
                            pass
                    ult = time.time()
                self.L.tox_iterate(self.t, None)
                if self.vencido():
                    self.violar('sem confirmação em 1 minuto')
                self.rede = self.L.tox_self_get_connection_status(self.t)
                self.par = self.L.tox_friend_get_connection_status(
                    self.t, self.amigo, None)
                espera = self.L.tox_iteration_interval(self.t)
            try:
                self.auto()
            except Exception:
                pass
            time.sleep(espera / 1000)
        self.L.tox_kill(self.t)

    def esperando(self):
        return bool(self.pedido) and time.time() - self.pedido[1] < 15

    def liberar(self, senha, troca_hw=False):
        if self.reg.get('bloqueado'):
            return 'Servidor VIOLADO: nenhuma senha será enviada.'
        if not self.esperando():
            return 'O servidor não está pedindo desbloqueio agora.'
        if self.reg.get('confirmar'):
            return 'Responda primeiro a confirmação de troca de hardware.'
        b = senha.encode('utf-8')
        if not 1 <= len(b) <= 256:
            return 'Digite a senha do LUKS.'
        violado = self.boot_violado()
        if violado:                 # sem opção de forçar
            return 'SENHA NÃO ENVIADA: ' + violado + '.'
        ruim = self.boot_diferente()
        if ruim and not troca_hw:   # sem botão para aceitar assim mesmo
            return 'Boot não confirmado pelo TPM (' + ruim + ').'
        eph = self.pedido[0]
        if eph == self.enviado:     # nunca cifrar 2x com a mesma chave
            return 'Já enviei para este pedido; aguarde o servidor.'
        k = _dh(bytes.fromhex(self.reg['l2_sk']), eph)
        claro = len(b).to_bytes(2, 'big') + b.ljust(256, b'\0')
        pct = b'\xa1' + ChaCha20Poly1305(k).encrypt(bytes(12), claro, eph)
        with self.lock:
            ok = self.L.tox_friend_send_lossless_packet(
                self.t, self.amigo, pct, len(pct), None)
        if not ok:
            return 'Falha no envio; tente de novo.'
        self.enviado = eph
        self.reg['usado'] = True      # vale uma vez no automático
        if self.reg.get('chave'):
            self.reg['trocar'] = True     # nova chave quando o servidor voltar
        self.salvar()
        return ''


def registrar(app, chamar_rpc, carregar_nos, pasta, servidores,
              avisar=lambda t: None):
    """servidores() -> (id_ativo, {id: nome})."""
    from flask import request, jsonify
    arq = os.path.join(pasta, 'desbloqueio.json')
    regs, nos_ativos = {}, {}
    trava = threading.RLock()

    def gravar():
        with trava:
            fd = os.open(arq + '.tmp',
                         os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'w') as f:
                json.dump({k: dict(v) for k, v in regs.items()}, f)
            os.replace(arq + '.tmp', arq)

    def nome(sid):
        return servidores()[1].get(sid) or 'Servidor'

    def iniciar(sid, reg):
        antigo = nos_ativos.pop(sid, None)
        if antigo:
            antigo.vivo = False
        if reg:
            regs[sid] = reg
            nos_ativos[sid] = No(reg, carregar_nos, gravar,
                                 lambda t: avisar(f'{nome(sid)}: {t}'))
        else:
            regs.pop(sid, None)

    def sincronizar(sid, no):
        """Pergunta ao servidor LIGADO as medidas aprovadas. -> erro."""
        r = chamar_rpc('disco.remoto_medidas', {}, 60, sid or None)
        if not r.get('sucesso'):
            return r.get('erro', 'Servidor não respondeu.')
        novo = {k: r[k] for k in ('pol', 'boot', 'boot_n')
                if r.get(k) and no.reg.get('ak' if k == 'pol' else 'boot')}
        if 'pol' in novo:
            novo['pol_n'] = novo.get('boot_n', no.reg.get('pol_n', 0))
        if any(no.reg.get(k) != v for k, v in novo.items()):
            no.reg.update(novo)
            gravar()
        return ''

    def trocar_chave(sid, no):
        """Com o servidor ligado: nova chave automática. Grava a nova ANTES
        de mandar apagar a antiga. -> erro."""
        atual = no.reg.get('chave')
        r = chamar_rpc('disco.chave_trocar', {'chave': atual}, 900,
                       sid or None)
        if not r.get('sucesso'):
            return r.get('erro', 'Servidor não respondeu.')
        with no.lock:
            if no.reg.get('chave') != atual:
                return 'o registro mudou durante a troca'
            no.reg['chave'] = r['chave']
            try:
                gravar()
            except Exception:
                no.reg['chave'] = atual      # a antiga continua no disco
                raise
        c = chamar_rpc('disco.chave_confirmar', {'chave': r['chave']}, 900,
                       sid or None)
        if not c.get('sucesso'):
            return c.get('erro', 'Servidor não respondeu.')
        with no.lock:
            no.reg.pop('trocar', None)
            no.anotar('chave do disco trocada')
        gravar()
        return ''

    # ── rede de guardiões ──
    arq_rev = os.path.join(pasta, 'revogacoes.json')
    try:
        with open(arq_rev) as f:
            revogar_fila = json.load(f)
    except (OSError, ValueError):
        revogar_fila = []

    def gravar_fila():
        with trava:
            fd = os.open(arq_rev + '.tmp',
                         os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'w') as f:
                json.dump(list(revogar_fila), f)
            os.replace(arq_rev + '.tmp', arq_rev)

    def revogar(sid, gsid=None, servidor_feito=False):
        """Tira um guardião (ou todos) do servidor sid. Se alguém estiver
        desligado, repete até conseguir."""
        reg = regs.get(sid) or {}
        g = reg.get('guardioes', {})
        for alvo in [gsid] if gsid else list(g):
            g.pop(alvo, None)
            with trava:
                revogar_fila[:] = [x for x in revogar_fila
                                   if (x['alvo'], x['g']) != (sid, alvo)]
                revogar_fila.append({'alvo': sid, 'g': alvo,
                                     't': servidor_feito, 'ok': False})
        gravar_fila()
        gravar()

    def aplicar_boot(no, r):
        """Medidas novas depois de o servidor refazer o initramfs."""
        if not no:
            return
        if r.get('pol') and no.reg.get('ak'):
            no.reg.update(pol=r['pol'], pol_n=r.get('boot_n', 0))
        if r.get('boot') and no.reg.get('boot'):
            no.reg.update(boot=r['boot'], boot_n=r.get('boot_n', 0))
        gravar()

    um_por_vez = threading.Lock()     # remover e adicionar não se cruzam

    def processar_revogacoes():
        with um_por_vez:
            _revogacoes()

    def _revogacoes():
        existentes = servidores()[1]
        for x in list(revogar_fila):
            if not x['t']:
                if x['alvo'] not in existentes:
                    x['t'] = True
                else:
                    r = chamar_rpc('disco.guardiao_remover', {'gid': x['g']},
                                   900, x['alvo'])
                    if r.get('sucesso'):
                        x['t'] = True
                        aplicar_boot(nos_ativos.get(x['alvo']), r)
            if not x['ok']:
                x['ok'] = x['g'] not in existentes or bool(chamar_rpc(
                    'guarda.remover', {'alvo': x['alvo']}, 60,
                    x['g']).get('sucesso'))
            with trava:
                if x['t'] and x['ok'] and x in revogar_fila:
                    revogar_fila.remove(x)
            gravar_fila()

    def adicionar_guardiao(sid, gsid, senha):
        with um_por_vez:
            return _adicionar(sid, gsid, senha)

    def _adicionar(sid, gsid, senha):
        no = nos_ativos.get(sid)
        if not no or no.reg.get('bloqueado'):
            return 'Ative antes o desbloqueio remoto deste servidor.'
        if gsid == sid or gsid not in servidores()[1]:
            return 'Escolha outro servidor.'
        p = chamar_rpc('guarda.preparar', {'alvo': sid}, 60, gsid)
        if not p.get('sucesso'):
            return f"{nome(gsid)}: {p.get('erro', 'não respondeu')}"
        r = chamar_rpc('disco.guardiao_adicionar', {
            'gid': gsid, 'nome': nome(gsid), 'tox_pk': p['tox_pk'],
            'l2_pk': p['l2_pk'], 'chave': no.reg.get('chave', ''),
            'senha': senha}, 900, sid or None)
        if not r.get('sucesso'):
            return r.get('erro', 'O servidor não respondeu.')
        aplicar_boot(no, r)
        dados = {k: no.reg.get(k) for k in (
            'hw', 'rede', 'ak', 'pol', 'pol_n', 'boot', 'boot_n', 'boot_k')
            if no.reg.get(k)}
        dados.update({k: r[k] for k in ('srv_tox', 'srv_l2', 'elo_tox',
                                        'elo_l2', 'chave')})
        a = chamar_rpc('guarda.ativar', {'alvo': sid, 'nome': nome(sid),
                                         'reg': dados}, 120, gsid)
        no.reg.setdefault('guardioes', {})[gsid] = {'visto': 0}
        if not a.get('sucesso'):
            revogar(sid, gsid)
            return f"{nome(gsid)}: {a.get('erro', 'não respondeu')}"
        with trava:           # adicionado: cancela a remoção antiga
            revogar_fila[:] = [x for x in revogar_fila
                               if (x['alvo'], x['g']) != (sid, gsid)]
        gravar_fila()
        no.anotar(f'guardião adicionado: {nome(gsid)}')
        return ''

    def vigiar_guardioes(consultar):
        """Histórico e alertas dos guardiões; repassa medidas novas."""
        for sid, no in list(nos_ativos.items()):
            if no.reg.get('bloqueado') and no.reg.get('guardioes'):
                revogar(sid)          # violado: ninguém mais libera
        existentes = servidores()[1]
        for sid, reg in list(regs.items()):
            for gsid in list(reg.get('guardioes', {})):
                if existentes and (sid not in existentes
                                   or gsid not in existentes):
                    revogar(sid, gsid)
        processar_revogacoes()
        if not consultar:
            return
        usados = {g for n in nos_ativos.values()
                  for g in n.reg.get('guardioes', {})}
        for gsid in usados:
            r = chamar_rpc('guarda.estado', {}, 60, gsid)
            if not r.get('sucesso'):
                continue
            for sid, no in list(nos_ativos.items()):
                info = no.reg.get('guardioes', {}).get(gsid)
                if info is None:
                    continue
                a = r['alvos'].get(sid)
                info['perdido'] = a is None
                if a is None:
                    continue
                for ev in a['eventos']:
                    if ev['n'] <= info.get('visto', 0):
                        continue
                    info['visto'] = ev['n']
                    if ev['tipo'] == 'liberou':
                        no.reg['usado'] = True    # trocar a identidade de boot
                    texto = f"guardião {nome(gsid)}: {ev['texto']}"
                    no.anotar(texto)
                    if ev['tipo'] in ('liberou', 'alerta'):
                        avisar(f'{nome(sid)}: {texto}')
                novo = {}
                if no.reg.get('pol_n', 0) > a.get('pol_n', 0):
                    novo.update(pol=no.reg.get('pol'), pol_n=no.reg['pol_n'])
                if no.reg.get('boot_n', 0) > a.get('boot_n', 0):
                    novo.update(boot=no.reg.get('boot'),
                                boot_n=no.reg['boot_n'])
                if no.reg.get('usado'):
                    novo['usada'] = no.reg.get('srv_tox')
                if novo:
                    chamar_rpc('guarda.atualizar', {'alvo': sid, 'reg': novo},
                               60, gsid)

    def estado_guardioes(ativo):
        reg = regs.get(ativo) or {}
        meus = reg.get('guardioes', {})
        saindo = {x['g'] for x in revogar_fila if x['alvo'] == ativo}
        todos = servidores()[1]
        return ([{'sid': s, 'nome': n or 'Servidor', 'guardiao': s in meus,
                  'saindo': s in saindo,
                  'perdido': bool(meus.get(s, {}).get('perdido'))}
                 for s, n in todos.items() if s != ativo],
                [nome(s) for s, r in list(regs.items())
                 if ativo in r.get('guardioes', {})])

    def renovar():
        """Com o servidor de volta, troca a identidade de boot usada."""
        volta = 0
        while True:
            time.sleep(30)
            volta += 1
            try:
                vigiar_guardioes(volta % 2 == 0)
            except Exception as e:
                print('guardiões:', e)
            for sid, no in list(nos_ativos.items()):
                if volta % 2 and not no.reg.get('usado') \
                        and not no.esperando() \
                        and (no.reg.get('boot') or no.reg.get('ak')):
                    try:          # atualização com o servidor ligado
                        sincronizar(sid, no)
                    except Exception:
                        pass
                if no.reg.get('trocar') and no.reg.get('chave') \
                        and not no.reg.get('usado') and not no.esperando():
                    try:
                        trocar_chave(sid, no)
                    except Exception:
                        pass                 # tenta de novo na próxima volta
                if not (no.reg.get('usado')
                        and time.time() - no.liberado > 60):
                    continue
                try:
                    r = chamar_rpc('disco.remoto_renovar',
                                   {'srv_tox': no.reg['srv_tox']}, 900,
                                   sid or None)
                    if nos_ativos.get(sid) is not no:
                        continue
                    if r.get('violado'):
                        no.violar('/boot alterado com o servidor desligado')
                    elif r.get('sucesso'):
                        no.reg.update(srv_tox=r['tox_pk'],
                                      srv_l2=r['l2_pk'], usado=False)
                        if r.get('pol') and no.reg.get('ak'):
                            no.reg.update(pol=r['pol'],
                                          pol_n=r.get('boot_n', 0))
                        if r.get('boot') and no.reg.get('boot'):
                            no.reg.update(boot=r['boot'],
                                          boot_n=r.get('boot_n', 0))
                        no.anotar('nova identidade de boot recebida')
                        iniciar(sid, no.reg)
                        gravar()
                except Exception:
                    pass

    if os.path.exists(arq):
        with open(arq) as f:
            dados = json.load(f)
        if 'tox_sk' in dados or 'bloqueado' in dados:    # formato antigo
            dados = {servidores()[0] or '': dados}
        for sid, reg in dados.items():
            try:
                iniciar(sid, reg)
            except Exception as e:
                regs[sid] = reg
                print('desbloqueio:', e)
        gravar()
    threading.Thread(target=renovar, daemon=True).start()

    @app.route('/api/admin/desbloqueio', methods=['GET', 'POST'])
    def api_desbloqueio():
        ativo = servidores()[0] or ''
        no = nos_ativos.get(ativo)
        if request.method == 'GET':
            txt = ('Não ativado para este servidor' if not no else
                   '🔔 SERVIDOR ESPERANDO DESBLOQUEIO' if no.esperando() else
                   'Senha enviada ao servidor' if time.time() - no.liberado < 600 else
                   'Aguardando pedido do servidor')
            if no and no.vivo:
                txt += (' · Tox deste PC: ' + ('conectado' if no.rede else
                        'SEM CONEXÃO') + ' · boot do servidor: '
                        + ('visível' if no.par else 'não visto'))
            alerta = ''
            if no and no.esperando():
                if not no.hw_ok:
                    alerta = 'HARDWARE DIFERENTE: responda a confirmação.'
                elif not no.rede_ok:
                    alerta = ('REDE DIFERENTE: o servidor pode ter sido '
                              'levado. Confirme antes de liberar.')
                else:
                    alerta = 'Hardware e roteador conferem.'
                violado = no.boot_violado()
                ruim = no.boot_diferente()
                if violado:
                    alerta = 'SENHA NÃO SERÁ ENVIADA: ' + violado + '.'
                elif ruim:
                    alerta = ('BOOT NÃO CONFIRMADO (' + ruim + '). Se você '
                              'não atualizou o sistema, NÃO libere.')
            if no and no.reg.get('bloqueado'):
                alerta = ('VIOLAÇÃO: identidade apagada. Verifique o servidor '
                          'no local, depois Desative e Ative.')
            pendentes = [{'sid': s, 'nome': nome(s), 'segundos': n.prazo()}
                         for s, n in list(nos_ativos.items())
                         if n.prazo() is not None]
            outros = [nome(s) for s, n in list(nos_ativos.items())
                      if s != ativo and n.esperando()]
            tpm = bool(no and no.reg.get('ak'))
            guardioes, guarda_de = estado_guardioes(ativo)
            return jsonify(guardioes=guardioes, guarda_de=guarda_de,
                           verifica_boot=bool(no and no.reg.get('boot')),
                           tpm_alg=((no.reg.get('pol') or {}).get(
                               'alg', 'sha256') if tpm else ''),
                           tpm=tpm, boot_ruim=bool(
                               no and no.esperando() and no.boot_diferente()),
                           alerta=alerta, pendentes=pendentes, outros=outros,
                           automatico=bool(no and no.reg.get('chave')),
                           historico=(no.reg.get('historico', [])
                                      if no else []),
                           estado=txt, ativo=bool(no),
                           esperando=bool(no and no.esperando()))
        d = request.get_json(silent=True) or {}
        senha = str(d.get('senha', ''))
        acao = d.get('acao')
        if acao == 'confirmar':
            alvo = nos_ativos.get(str(d.get('sid', '')))
            if not alvo:
                return jsonify(erro='Servidor não encontrado.')
            fui_eu = d.get('fui_eu') is True
            erro = alvo.confirmar(fui_eu, senha)
            aviso = ''
            sid = str(d.get('sid', ''))
            if alvo.reg.get('guardioes') and (not erro or
                                              alvo.reg.get('bloqueado')):
                revogar(sid)    # hardware novo ou violado: guardiões saem
                aviso = ' Guardiões removidos' + (
                    '; adicione de novo.' if fui_eu else '.')
            return jsonify(erro=erro, mensagem=(
                'Senha enviada ao servidor.' if fui_eu else
                'Servidor BLOQUEADO: identidade apagada.') + aviso)
        if acao == 'mostrar_chave':
            chave = no.reg.get('chave') if no else ''
            if not chave:
                return jsonify(erro='Não há chave automática guardada. Use a '
                                    'sua senha longa do LUKS.')
            return jsonify(chave=chave)
        if acao == 'guardiao_add':
            erro = adicionar_guardiao(ativo, str(d.get('gsid', '')), senha)
            return jsonify(erro=erro, mensagem='Guardião adicionado.')
        if acao == 'guardiao_del':
            revogar(ativo, str(d.get('gsid', '')))
            processar_revogacoes()
            falta = any(x['alvo'] == ativo for x in revogar_fila)
            return jsonify(mensagem='Guardião removido.' if not falta else
                           'Remoção pendente: termino quando os dois '
                           'servidores estiverem ligados.')
        if acao == 'sincronizar':
            if not no:
                return jsonify(erro='Não ativado.')
            erro = sincronizar(ativo, no)
            return jsonify(erro=erro and 'NÃO reinicie: ' + erro,
                           mensagem='Cliente atualizado: pode reiniciar.')
        if acao == 'liberar':
            erro = no.liberar(senha) if no else 'Não ativado.'
            return jsonify(erro=erro, mensagem='Senha enviada. Se estiver errada, o pedido volta.')
        if acao == 'desativar':
            r = chamar_rpc('disco.remoto_desativar', {'senha': senha}, 900,
                           ativo or None)
            if r.get('sucesso'):
                revogar(ativo, servidor_feito=True)
                iniciar(ativo, None)
                gravar()
            return jsonify(r)
        if acao != 'ativar':
            return jsonify(erro='Ação inválida.')
        tox_sk, l2_sk = os.urandom(32), os.urandom(32)
        r = chamar_rpc('disco.remoto_ativar', {
            'senha': senha, 'tox_pk': pub(tox_sk).hex(),
            'l2_pk': pub(l2_sk).hex(),
            'auto': bool(d.get('auto'))}, 900, ativo or None)
        if not r.get('sucesso'):
            return jsonify(erro=r.get('erro', 'Falhou'))
        revogar(ativo, servidor_feito=True)      # o servidor já apagou
        iniciar(ativo, {
            'tox_sk': tox_sk.hex(), 'l2_sk': l2_sk.hex(),
            'srv_tox': r['tox_pk'], 'srv_l2': r['l2_pk'],
            'hw': r['hw'], 'rede': r['rede'], 'chave': r['chave'],
            'ak': r.get('ak', ''), 'pol': r.get('pol', {}),
            'pol_n': r.get('boot_n', 0),
            'boot': r.get('boot', ''), 'boot_k': r.get('boot_k', ''),
            'boot_n': r.get('boot_n', 0)})
        gravar()
        return jsonify(mensagem=r['mensagem'])
