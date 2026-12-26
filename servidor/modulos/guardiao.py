# -*- coding: utf-8 -*-
"""guardiao.py - rede de guardiões: um servidor libera o disco de outro
quando o cliente do administrador não responde.

Dois papéis, e o mesmo servidor pode ter os dois:
  Guarda  quem libera. Guarda uma chave própria do disco do outro (nunca a
          senha) e aplica as MESMAS conferências do cliente. Nunca aprova
          mudança: na dúvida não envia nada e avisa o cliente.
  Elo     o servidor protegido, já ligado. Informa ao guardião a identidade
          de boot atual e troca a chave que ele usou.
"""
import os
import json
import time
import queue
import logging
import threading
import ctypes

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from modulos import verificador as vf
from modulos import disco_luks as dl
from modulos import disco_remoto as dr
from modulos import boot_hash as bh

logger = logging.getLogger('RRFS.Guardiao')

ESPERA = 180            # segundos pedindo sem resposta antes do guardião agir
ESPERA_PROVA = 120      # prazo extra para a prova do TPM chegar
SLOTS = tuple((n, n + 1) for n in range(8, 24, 2))      # 8 guardiões
MSG = 170               # mensagem do elo (guardião <-> servidor ligado)
RENOVA_ELO = 300


def _gravar_json(arq, dados):
    os.makedirs(os.path.dirname(arq), mode=0o700, exist_ok=True)
    dl._escrever(arq + '.tmp', json.dumps(dados), 0o600)
    os.replace(arq + '.tmp', arq)


def _ler_json(arq):
    try:
        with open(arq) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _k_elo(sk, pk):
    return vf.hashlib.blake2b(b'rrfs-elo', key=vf._dh(sk, pk),
                              digest_size=32).digest()


def _cifrar(k, lado, msg):
    n = os.urandom(12)
    return bytes([MSG]) + n + ChaCha20Poly1305(k).encrypt(
        n, json.dumps(msg).encode(), lado)


def _decifrar(k, lado, pct):
    try:
        m = json.loads(ChaCha20Poly1305(k).decrypt(pct[1:13], pct[13:], lado))
        return m if isinstance(m, dict) else None
    except Exception:
        return None


def _hex(v, n=64):
    return (isinstance(v, str) and len(v) == n
            and all(c in '0123456789abcdef' for c in v))


# ══════════════════════════ GUARDIÃO ══════════════════════════

class NoGuardiao(vf.No):
    """Vigia o boot de UM servidor. Mesmas conferências do cliente."""

    def __init__(self, reg, nos, salvar):
        self.elo = None
        self.sessao = None
        self.inicio = (None, 0)      # (efêmera, primeiro pedido)
        self.avisos = set()
        self.conectado_elo = False
        super().__init__(reg, nos, salvar)
        with self.lock:
            self.elo = self.L.tox_friend_add_norequest(
                self.t, bytes.fromhex(reg['elo_tox']), None)

    # o guardião não apaga identidade nem abre confirmação: só recusa
    def conferir_hardware(self, hw, rede):
        pass

    def vencido(self):
        return False

    def evento(self, tipo, texto, uma_vez=None):
        if uma_vez is not None:
            if uma_vez in self.avisos:
                return
            self.avisos.add(uma_vez)
        self.reg['seq'] = self.reg.get('seq', 0) + 1
        ev = self.reg.setdefault('eventos', [])
        ev.append({'n': self.reg['seq'], 'tipo': tipo,
                   'texto': time.strftime('%d/%m %H:%M ') + texto})
        del ev[:-30]
        self.salvar()

    def auto(self):
        if not (self.reg.get('chave') and self.esperando()):
            return
        eph, agora = self.pedido[0], time.time()
        if eph == self.feito:
            return
        if self.inicio[0] != eph:
            self.inicio = (eph, agora)
        passou = agora - self.inicio[1]
        if passou < ESPERA:          # o cliente tem a preferência
            return
        ruim = self.boot_violado() or self.boot_diferente()
        if not self.hw_ok:
            ruim = 'hardware diferente'
        elif not self.rede_ok:
            ruim = 'rede (roteador) diferente'
        if ruim:
            tem_tudo = not self.reg.get('ak') or (
                self.prova and self.prova[0] == eph
                and self.log and self.log[0] == eph)
            if tem_tudo or passou > ESPERA + ESPERA_PROVA:
                self.evento('alerta', 'NÃO liberei: ' + ruim,
                            (eph, ruim))
            return
        if self.reg.get('usada') == self.reg['srv_tox']:
            self.evento('alerta', 'NÃO liberei: o seu cliente já liberou esta '
                        'identidade de boot (possível cópia)', (eph, 'usada'))
            return
        limite = 3 if self.reg.get('ak') else 1
        if self.reg.get('usos', 0) >= limite:
            self.evento('alerta', 'NÃO liberei: já liberei antes e o servidor '
                        'não confirmou que ligou (possível cópia)', (eph, 'uso'))
            return
        if self.liberar(self.reg['chave']):
            return                   # tenta de novo no próximo ciclo
        self.feito = eph
        self.reg['usos'] = self.reg.get('usos', 0) + 1
        self.evento('liberou', 'liberei o disco (o cliente não respondeu)')

    def _enviar_elo(self, msg):
        k = _k_elo(bytes.fromhex(self.reg['l2_sk']),
                   bytes.fromhex(self.reg['elo_l2']))
        pct = _cifrar(k, b'G', msg)
        with self.lock:
            self.L.tox_friend_send_lossless_packet(
                self.t, self.elo, pct, len(pct), None)

    def _trocar_amigo(self, tox_pk, l2_pk):
        """O servidor tem nova identidade de boot."""
        with self.lock:
            self.L.tox_friend_delete(self.t, self.amigo, None)
            self.amigo = self.L.tox_friend_add_norequest(
                self.t, bytes.fromhex(tox_pk), None)
        self.reg.update(srv_tox=tox_pk, srv_l2=l2_pk)
        self.pedido = self.prova = self.log = self.resumo = None
        self.feito = self.enviado = None

    def _recebido(self, t, f, dados, n, u):
        d = ctypes.string_at(dados, n)
        if f != self.elo:
            if f == self.amigo:
                super()._recebido(t, f, dados, n, u)
            return
        if not 29 < n <= 1373 or d[0] != MSG:
            return
        k = _k_elo(bytes.fromhex(self.reg['l2_sk']),
                   bytes.fromhex(self.reg['elo_l2']))
        m = _decifrar(k, b'T', d)
        if m:
            try:
                self._do_elo(m)
            except Exception as e:
                logger.error(f'elo: {e}')

    def _do_elo(self, m):
        tipo, s = m.get('t'), m.get('s')
        if not _hex(s, 32):
            return
        if tipo == 'ola':
            tox_pk, l2_pk = m.get('tox'), m.get('l2')
            if not (_hex(tox_pk) and _hex(l2_pk)):
                return
            if tox_pk != self.reg['srv_tox'] or l2_pk != self.reg['srv_l2']:
                self._trocar_amigo(tox_pk, l2_pk)
                self.salvar()
            self.sessao = s
            self._enviar_elo({'t': 'chave', 's': s, 'chave': self.reg['chave'],
                              'trocar': bool(self.reg.get('usado')
                                             or self.reg.get('usos'))})
        elif tipo == 'nova' and s == self.sessao and _hex(m.get('chave')):
            self.reg['chave'] = m['chave']
            self.reg.pop('usado', None)
            self.reg.pop('trocar', None)
            self.reg['usos'] = 0
            self.avisos.clear()
            self.evento('ok', 'o servidor ligou e trocou a minha chave')
            self._enviar_elo({'t': 'guardada', 's': s})


class Guarda:
    """Os servidores que ESTE servidor protege."""

    def __init__(self, base_dir, disco, nos):
        self.arq = os.path.join(base_dir, 'dados', 'guarda.json')
        self.disco, self.nos = disco, nos
        self.regs = _ler_json(self.arq)
        self.ativos, self.pendentes = {}, {}
        self.trava = threading.RLock()

    def salvar(self):
        with self.trava:
            _gravar_json(self.arq, {k: dict(v) for k, v in self.regs.items()})

    def _ligar(self, alvo):
        antigo = self.ativos.pop(alvo, None)
        if antigo:
            antigo.vivo = False
        if alvo in self.regs:
            self.ativos[alvo] = NoGuardiao(self.regs[alvo], self.nos,
                                           self.salvar)

    def iniciar(self):
        for alvo in list(self.regs):
            try:
                self._ligar(alvo)
            except Exception as e:
                logger.error(f'guardião de {alvo}: {e}')

    def preparar(self, a):
        alvo = str(a.get('alvo', ''))[:64]
        if not alvo:
            return {'sucesso': False, 'erro': 'Servidor não informado.'}
        if not self.disco._detectar().get('luks'):
            return {'sucesso': False, 'erro':
                    'Este servidor não tem o disco criptografado (LUKS): não '
                    'pode guardar a chave de outro.'}
        ident = (os.urandom(32).hex(), os.urandom(32).hex())
        self.pendentes[alvo] = ident
        return {'sucesso': True,
                'tox_pk': vf.pub(bytes.fromhex(ident[0])).hex(),
                'l2_pk': vf.pub(bytes.fromhex(ident[1])).hex()}

    CAMPOS_HEX = ('srv_tox', 'srv_l2', 'elo_tox', 'elo_l2', 'chave')
    CAMPOS = ('hw', 'rede', 'ak', 'pol', 'pol_n', 'boot', 'boot_n', 'boot_k')

    def ativar(self, a):
        alvo = str(a.get('alvo', ''))[:64]
        dados, ident = a.get('reg'), self.pendentes.pop(alvo, None)
        if not ident or not isinstance(dados, dict) or not all(
                _hex(dados.get(c)) for c in self.CAMPOS_HEX):
            return {'sucesso': False, 'erro': 'Registro inválido.'}
        reg = {c: dados[c] for c in self.CAMPOS_HEX + self.CAMPOS if c in dados}
        reg.update(tox_sk=ident[0], l2_sk=ident[1],
                   nome=str(a.get('nome', ''))[:60], usos=0, seq=0)
        with self.trava:
            self.regs[alvo] = reg
            self.salvar()
        self._ligar(alvo)
        return {'sucesso': True}

    def remover(self, a):
        alvo = str(a.get('alvo', ''))[:64]
        self.pendentes.pop(alvo, None)
        with self.trava:
            self.regs.pop(alvo, None)
            self.salvar()
        self._ligar(alvo)
        return {'sucesso': True}

    def atualizar(self, a):
        """O cliente confirmou dados novos. Política/boot só avançam."""
        alvo = str(a.get('alvo', ''))[:64]
        novo = a.get('reg') or {}
        no = self.ativos.get(alvo)
        if not no:
            return {'sucesso': False, 'erro': 'Não sou guardião deste.'}
        with no.lock:
            if novo.get('pol') and novo.get('pol_n', 0) > no.reg.get('pol_n', 0):
                no.reg.update(pol=novo['pol'], pol_n=novo['pol_n'])
            if novo.get('boot') and \
                    novo.get('boot_n', 0) > no.reg.get('boot_n', 0):
                no.reg.update(boot=novo['boot'], boot_n=novo['boot_n'])
            if _hex(novo.get('usada')):
                no.reg['usada'] = novo['usada']
            no.veredito = (None, None)
        self.salvar()
        return {'sucesso': True}

    def estado(self, a=None):
        return {'sucesso': True, 'alvos': {
            alvo: {'nome': r.get('nome', ''), 'eventos': r.get('eventos', []),
                   'pol_n': r.get('pol_n', 0), 'boot_n': r.get('boot_n', 0)}
            for alvo, r in list(self.regs.items())}}


# ══════════════════════ SERVIDOR PROTEGIDO ══════════════════════

class Elo:
    """Lado do servidor ligado: gerencia os seus guardiões."""

    def __init__(self, disco, nos):
        self.disco, self.nos = disco, nos
        self.fila = queue.Queue()
        self.vistos = {}          # amigo -> (gid, conectado, último 'ola')
        self.sessoes = {}         # gid -> (sessão, slot antigo, chave nova)
        self.parar = False

    @property
    def arq(self):
        return os.path.join(dr.D, 'guardioes.json')

    def _cfg(self):
        return _ler_json(self.arq)

    def _boot_ids(self):
        """(tox_sk, l2_sk) atuais do boot -> públicas."""
        conf = dl._ler(os.path.join(dr.D, 'boot.conf'))
        sk = dict(x.split()[:2] for x in conf.splitlines()
                  if x.startswith(('tox_sk ', 'l2_sk ')))
        if len(sk) != 2:
            return None
        return (vf.pub(bytes.fromhex(sk['tox_sk'])).hex(),
                vf.pub(bytes.fromhex(sk['l2_sk'])).hex())

    def _gravar_boot(self, guardas):
        """Reescreve as linhas 'guard' do boot e refaz o initramfs."""
        conf = os.path.join(dr.D, 'boot.conf')
        antigo = dl._ler(conf)
        linhas = [x for x in antigo.splitlines() if not x.startswith('guard ')]
        linhas += [f"guard {g['tox']} {g['l2']}" for g in guardas.values()]
        with bh.autorizada():
            dl._escrever(conf, '\n'.join(linhas) + '\n')
            ok, err = self.disco._update_initramfs()
        if not ok:
            dl._escrever(conf, antigo)
            self.disco._update_initramfs()
            raise RuntimeError('initramfs: ' + err[-150:])

    def adicionar(self, a):
        disco = self.disco
        gid = str(a.get('gid', ''))[:64]
        tox_pk, l2_pk = str(a.get('tox_pk', '')), str(a.get('l2_pk', ''))
        if not (gid and _hex(tox_pk) and _hex(l2_pk)):
            return {'sucesso': False, 'erro': 'Dados do guardião inválidos.'}
        det = disco._detectar()
        if not disco.cfg.get('remoto') or not det.get('luks'):
            return {'sucesso': False, 'erro': 'Ative antes o desbloqueio '
                    'remoto deste servidor.'}
        dev = det['dispositivo']
        with disco._lock:
            if dr.vigiar_boot(disco) or not bh.confere():
                return {'sucesso': False,
                        'erro': '/boot alterado sem autorização.'}
            # autoriza com a chave automática do cliente ou com a senha
            chave = str(a.get('chave', ''))
            _, autoriza, _, _, erro = dr._slot_da_chave(disco, {'chave': chave})
            if erro:
                autoriza = str(a.get('senha', ''))
                if not autoriza or not disco._testar_senha(dev, autoriza):
                    return {'sucesso': False,
                            'erro': 'Informe a senha do LUKS (correta).'}
            cfg = self._cfg()
            cfg.setdefault('tox_sk', os.urandom(32).hex())
            cfg.setdefault('l2_sk', os.urandom(32).hex())
            guardas = cfg.setdefault('guardas', {})
            if gid in guardas:
                par = guardas[gid]['slots']
            else:
                usados = [g['slots'][0] for g in guardas.values()]
                livres = [p for p in SLOTS if p[0] not in usados]
                if not livres:
                    return {'sucesso': False, 'erro': 'Limite de 8 guardiões.'}
                par = list(livres[0])
            for n in par:
                if n in disco._slots_ativos(dev)[0]:
                    ok, err = disco._kill_slot(dev, autoriza, n)
                    if not ok:
                        return {'sucesso': False, 'erro': 'LUKS: ' + err}
            nova = os.urandom(32).hex()
            ok, err = disco._add_slot(dev, autoriza, nova, par[0])
            if not ok or not disco._testar_senha(dev, nova, par[0]):
                return {'sucesso': False, 'erro': 'LUKS: ' + err}
            guardas[gid] = {'nome': str(a.get('nome', ''))[:60], 'tox': tox_pk,
                            'l2': l2_pk, 'slots': list(par)}
            try:
                _gravar_json(self.arq, cfg)
                # ativado numa versão anterior? o programa antigo ignora
                # as linhas 'guard': compila o atual
                dr.compilar(os.path.join(dr.D, 'rrfs-boot'))
                self._gravar_boot(guardas)
            except Exception as e:
                guardas.pop(gid)
                _gravar_json(self.arq, cfg)
                disco._kill_slot(dev, autoriza, par[0])
                return {'sucesso': False, 'erro': str(e)}
            disco._evento(f"Guardião adicionado: {guardas[gid]['nome']}")
            ids = self._boot_ids()
        return {'sucesso': True, 'chave': nova,
                'srv_tox': ids[0], 'srv_l2': ids[1],
                'elo_tox': vf.pub(bytes.fromhex(cfg['tox_sk'])).hex(),
                'elo_l2': vf.pub(bytes.fromhex(cfg['l2_sk'])).hex(),
                'pol': dr._politica(), 'boot': bh.aprovado(),
                'boot_n': bh.numero()}

    def remover(self, a):
        """Revogar nunca exige senha: só tira acesso."""
        disco = self.disco
        gid = str(a.get('gid', ''))[:64]
        with disco._lock:
            cfg = self._cfg()
            g = cfg.get('guardas', {}).get(gid)
            if not g:
                return {'sucesso': True}
            det = disco._detectar()
            dev = det.get('dispositivo', '')
            ativos = disco._slots_ativos(dev)[0] if det.get('luks') else []
            if not ativos:          # disco LUKS sempre tem algum slot
                return {'sucesso': False,
                        'erro': 'Não consegui ler o disco; tento de novo.'}
            for n in g['slots']:
                if n in ativos:
                    rc, _, err = dl._run(
                        ['cryptsetup', 'luksKillSlot', '-q', dev, str(n)])
                    if rc:
                        return {'sucesso': False,
                                'erro': 'LUKS: ' + err[-150:]}
            cfg['guardas'].pop(gid)
            _gravar_json(self.arq, cfg)
            pols = {}
            if disco.cfg.get('remoto'):
                try:
                    self._gravar_boot(cfg['guardas'])
                    pols = {'pol': dr._politica(), 'boot': bh.aprovado(),
                            'boot_n': bh.numero()}
                except Exception as e:      # a chave já não abre o disco
                    logger.error(f'boot sem o guardião: {e}')
            disco._evento(f"Guardião removido: {g.get('nome', '')}")
        return dict({'sucesso': True}, **pols)

    # ── troca de chave ──
    def _abre(self, dev, chave, par):
        ativos = self.disco._slots_ativos(dev)[0]
        for n, outro in (par, par[::-1]):
            if n in ativos and self.disco._testar_senha(dev, chave, n):
                return n, outro
        return None, None

    def _chave_recebida(self, gid, m):
        """Guardião mandou a chave atual: cria a próxima no outro slot."""
        disco = self.disco
        with disco._lock:
            g = self._cfg().get('guardas', {}).get(gid)
            det = disco._detectar()
            if not g or not det.get('luks'):
                return None
            dev, atual = det['dispositivo'], str(m.get('chave', ''))
            if not _hex(atual):
                return None
            sobra = set(g['slots']) <= set(disco._slots_ativos(dev)[0])
            if not (m.get('trocar') or sobra):
                return None
            n, outro = self._abre(dev, atual, list(g['slots']))
            if n is None:
                disco._evento(f"Guardião {g['nome']}: a chave dele não abre o "
                              'disco (adicione-o de novo)')
                return None
            if outro in disco._slots_ativos(dev)[0]:
                disco._kill_slot(dev, atual, outro)
            if not m.get('trocar'):
                return None
            nova = os.urandom(32).hex()
            ok, err = disco._add_slot(dev, atual, nova, outro)
            if not ok or not disco._testar_senha(dev, nova, outro):
                logger.error(f'guardião {gid}: {err}')
                return None
        self.sessoes[gid] = (m['s'], n, nova)
        return {'t': 'nova', 's': m['s'], 'chave': nova}

    def _guardada(self, gid, m):
        s = self.sessoes.get(gid)
        if not s or s[0] != m.get('s'):
            return
        del self.sessoes[gid]
        disco = self.disco
        with disco._lock:
            det = disco._detectar()
            if det.get('luks') and s[1] in disco._slots_ativos(det['dispositivo'])[0]:
                disco._kill_slot(det['dispositivo'], s[2], s[1])
            disco._evento('Chave de um guardião trocada')

    # ── nó Tox do elo ──
    def loop(self):
        while not self.parar:
            try:
                cfg = self._cfg()
                if not (cfg.get('guardas') and self.disco.cfg.get('remoto')):
                    time.sleep(5)
                    continue
                self._rodar(cfg)
            except Exception as e:
                logger.error(f'elo: {e}')
                time.sleep(30)

    def _rodar(self, cfg):
        L = vf._lib()
        o = L.tox_options_new(None)
        L.tox_options_set_ipv6_enabled(o, False)
        L.tox_options_set_savedata_type(o, 2)
        sk = ctypes.create_string_buffer(bytes.fromhex(cfg['tox_sk']), 32)
        L.tox_options_set_savedata_data(o, sk, 32)
        t = L.tox_new(o, None)
        if not t:
            raise RuntimeError('tox_new falhou')
        amigos, chegada = {}, queue.Queue()

        def recebido(tox, f, dados, n, u):
            chegada.put((f, ctypes.string_at(dados, n)))
        cb = vf.CB(recebido)
        L.tox_callback_friend_lossless_packet(t, cb)
        guardas = cfg['guardas']
        for gid, g in guardas.items():
            f = L.tox_friend_add_norequest(t, bytes.fromhex(g['tox']), None)
            amigos[f] = [gid, _k_elo(bytes.fromhex(cfg['l2_sk']),
                                     bytes.fromhex(g['l2'])), 0, None]
        marca = self._marca()
        boot, olhar, ids = 0, 0, None

        def enviar(f, msg):
            pct = _cifrar(amigos[f][1], b'T', msg)
            return L.tox_friend_send_lossless_packet(t, f, pct, len(pct), None)

        try:
            while not self.parar:
                agora = time.time()
                if agora - olhar > 5:
                    olhar = agora
                    if self._marca() != marca or not self.disco.cfg.get('remoto'):
                        return
                    novo = self._boot_ids()
                    if novo != ids:          # nova identidade: avisa já
                        ids = novo
                        for d in amigos.values():
                            d[2] = 0
                if agora - boot > 60:
                    for n in self.nos():
                        try:
                            h, k = n['ip'].encode(), bytes.fromhex(
                                n['chave_publica'])
                            L.tox_bootstrap(t, h, int(n['porta']), k, None)
                            L.tox_add_tcp_relay(t, h, int((n.get('tcp_ports')
                                                or [n['porta']])[0]), k, None)
                        except (KeyError, ValueError):
                            pass
                    boot = agora
                L.tox_iterate(t, None)
                for f, d in amigos.items():
                    if not L.tox_friend_get_connection_status(t, f, None):
                        d[2] = 0
                    elif ids and agora - d[2] > RENOVA_ELO:
                        d[3] = os.urandom(16).hex()
                        if enviar(f, {'t': 'ola', 's': d[3], 'tox': ids[0],
                                      'l2': ids[1]}):
                            d[2] = agora
                while not chegada.empty():
                    f, pct = chegada.get()
                    d = amigos.get(f)
                    if not d or len(pct) < 30 or pct[0] != MSG:
                        continue
                    m = _decifrar(d[1], b'G', pct)
                    if not m or m.get('s') != d[3]:
                        continue
                    if m.get('t') == 'chave':
                        r = self._chave_recebida(d[0], m)
                        if r:
                            enviar(f, r)
                    elif m.get('t') == 'guardada':
                        self._guardada(d[0], m)
                time.sleep(L.tox_iteration_interval(t) / 1000)
        finally:
            L.tox_kill(t)

    def _marca(self):
        try:
            return os.stat(self.arq).st_mtime_ns
        except OSError:
            return 0
