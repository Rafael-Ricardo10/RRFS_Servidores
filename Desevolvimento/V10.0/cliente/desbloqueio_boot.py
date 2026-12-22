# -*- coding: utf-8 -*-
"""Cliente: recebe o pedido do boot, confere hardware e roteador e libera.
Na liberação automática guarda uma chave própria, nunca a senha do LUKS."""
import os
import json
import time
import ctypes
import ctypes.util
import hashlib
import threading

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

P = ctypes.c_void_p
U8 = ctypes.c_char_p
CB = ctypes.CFUNCTYPE(None, P, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint8),
                      ctypes.c_size_t, P)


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

    def __init__(self, reg, nos, salvar=lambda: None):
        self.reg, self.nos, self.salvar = reg, nos, salvar
        self.hw_ok = self.rede_ok = False
        self.feito, self.tentativas = None, []
        self.pedido = None          # (eph_pk, quando)
        self.liberado = 0
        self.vivo = True
        self.rede = self.par = 0
        self.lock = threading.RLock()
        if reg.get('bloqueado'):     # violado: não volta ao Tox
            self.vivo = False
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
        if n == 129 and d[0] == 160:
            k = _dh(bytes.fromhex(self.reg['l2_sk']),
                    bytes.fromhex(self.reg['srv_l2']))
            tag = hashlib.blake2b(d[1:97], key=k, digest_size=32).digest()
            if tag == d[97:]:
                self.hw_ok = d[33:65].hex() == self.reg.get('hw')
                self.rede_ok = (any(d[65:97])
                                and d[65:97].hex() == self.reg.get('rede'))
                self.pedido = (d[1:33], time.time())
                if not self.hw_ok:
                    self.violar('hardware diferente')
        elif d == b'\xa2':
            self.pedido, self.liberado = None, time.time()

    def anotar(self, texto):
        h = self.reg.setdefault('historico', [])
        h.append(time.strftime('%d/%m %H:%M ') + texto)
        del h[:-10]
        self.salvar()

    def violar(self, motivo):
        """Apaga identidade e chave: nada mais é enviado a este boot."""
        for k in ('tox_sk', 'l2_sk', 'srv_tox', 'srv_l2', 'chave', 'usado',
                  'hw', 'rede'):
            self.reg.pop(k, None)
        self.reg['bloqueado'] = True
        self.pedido, self.vivo = None, False
        self.anotar(f'VIOLAÇÃO ({motivo}): identidade apagada')

    def auto(self):
        """Libera sozinho só se hardware E roteador conferirem."""
        chave = self.reg.get('chave')
        if not (chave and self.esperando() and self.pedido[0] != self.feito):
            return
        self.feito = self.pedido[0]
        if self.reg.get('bloqueado'):
            return
        if not self.hw_ok:
            self.violar('hardware diferente')
            return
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

    def liberar(self, senha):
        if self.reg.get('bloqueado'):
            return 'Servidor VIOLADO: nenhuma senha será enviada.'
        if not self.esperando():
            return 'O servidor não está pedindo desbloqueio agora.'
        b = senha.encode('utf-8')
        if not 1 <= len(b) <= 256:
            return 'Digite a senha do LUKS.'
        eph = self.pedido[0]
        k = _dh(bytes.fromhex(self.reg['l2_sk']), eph)
        claro = len(b).to_bytes(2, 'big') + b.ljust(256, b'\0')
        pct = b'\xa1' + ChaCha20Poly1305(k).encrypt(bytes(12), claro, eph)
        with self.lock:
            ok = self.L.tox_friend_send_lossless_packet(
                self.t, self.amigo, pct, len(pct), None)
        if not ok:
            return 'Falha no envio; tente de novo.'
        self.reg['usado'] = True      # vale uma vez no automático
        self.salvar()
        return ''


def registrar(app, chamar_rpc, carregar_nos, pasta):
    from flask import request, jsonify
    arq = os.path.join(pasta, 'desbloqueio.json')
    estado = {'no': None}

    def iniciar(reg):
        if estado['no']:
            estado['no'].vivo = False
        estado['no'] = No(reg, carregar_nos,
                          lambda: gravar(reg)) if reg else None

    def gravar(reg):
        fd = os.open(arq + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                     0o600)
        with os.fdopen(fd, 'w') as f:
            json.dump(reg, f)
        os.replace(arq + '.tmp', arq)

    def renovar():
        """Com o servidor de volta, troca a identidade de boot usada."""
        while True:
            time.sleep(30)
            no = estado['no']
            if not (no and no.reg.get('usado')
                    and time.time() - no.liberado > 60):
                continue
            try:
                r = chamar_rpc('disco.remoto_renovar',
                               {'srv_tox': no.reg['srv_tox']}, 900)
                if r.get('violado') and estado['no'] is no:
                    no.violar('/boot alterado com o servidor desligado')
                elif r.get('sucesso') and estado['no'] is no:
                    no.reg.update(srv_tox=r['tox_pk'], srv_l2=r['l2_pk'],
                                  usado=False)
                    no.anotar('nova identidade de boot recebida')
                    iniciar(no.reg)
            except Exception:
                pass

    threading.Thread(target=renovar, daemon=True).start()

    if os.path.exists(arq):
        with open(arq) as f:
            iniciar(json.load(f))

    @app.route('/api/admin/desbloqueio', methods=['GET', 'POST'])
    def api_desbloqueio():
        no = estado['no']
        if request.method == 'GET':
            txt = ('Não ativado neste PC' if not no else
                   '🔔 SERVIDOR ESPERANDO DESBLOQUEIO' if no.esperando() else
                   'Senha enviada ao servidor' if time.time() - no.liberado < 600 else
                   'Aguardando pedido do servidor')
            if no:
                txt += (' · Tox deste PC: ' + ('conectado' if no.rede else
                        'SEM CONEXÃO') + ' · boot do servidor: '
                        + ('visível' if no.par else 'não visto'))
            alerta = ''
            if no and no.esperando():
                if not no.hw_ok:
                    alerta = ('HARDWARE DIFERENTE: possível clone ou HD '
                              'roubado. NÃO libere.')
                elif not no.rede_ok:
                    alerta = ('REDE DIFERENTE: o servidor pode ter sido '
                              'levado. Confirme antes de liberar.')
                else:
                    alerta = 'Hardware e roteador conferem.'
            if no and no.reg.get('bloqueado'):
                alerta = ('VIOLAÇÃO detectada: identidade apagada. Verifique '
                          'o servidor no local, depois Desative e Ative.')
            return jsonify(alerta=alerta, automatico=bool(
                               no and no.reg.get('chave')),
                           historico=(no.reg.get('historico', [])
                                      if no else []),
                           estado=txt, ativo=bool(no),
                           esperando=bool(no and no.esperando()))
        d = request.get_json(silent=True) or {}
        senha = str(d.get('senha', ''))
        if d.get('acao') == 'liberar':
            erro = no.liberar(senha) if no else 'Não ativado.'
            return jsonify(erro=erro, mensagem='Senha enviada. Se estiver errada, o pedido volta.')
        if d.get('acao') == 'desativar':
            r = chamar_rpc('disco.remoto_desativar', {'senha': senha}, 900)
            if r.get('sucesso'):
                iniciar(None)
                if os.path.exists(arq):
                    os.remove(arq)
            return jsonify(r)
        tox_sk, l2_sk = os.urandom(32), os.urandom(32)
        r = chamar_rpc('disco.remoto_ativar', {
            'senha': senha, 'tox_pk': pub(tox_sk).hex(),
            'l2_pk': pub(l2_sk).hex(),
            'auto': bool(d.get('auto'))}, 900)
        if not r.get('sucesso'):
            return jsonify(erro=r.get('erro', 'Falhou'))
        reg = {'tox_sk': tox_sk.hex(), 'l2_sk': l2_sk.hex(),
               'srv_tox': r['tox_pk'], 'srv_l2': r['l2_pk'],
               'hw': r['hw'], 'rede': r['rede'], 'chave': r['chave']}
        gravar(reg)
        iniciar(reg)
        return jsonify(mensagem=r['mensagem'])
