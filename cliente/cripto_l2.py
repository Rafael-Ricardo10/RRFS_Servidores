#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
cripto_l2.py - RRFS v4.1 - SEGUNDA camada de criptografia (ponta a ponta)

Arquivo IDÊNTICO no servidor e no cliente. Roda POR CIMA do Tox: se a
criptografia do Tox (não auditada) falhar, o conteúdo continua protegido.

Construção (estilo Noise_IK + PSK, só com primitivas auditadas da
biblioteca 'cryptography' / OpenSSL — NÃO usa a libsodium do Tox):
  * X25519 (troca de chaves)          * ChaCha20-Poly1305 (AEAD)
  * HKDF-SHA512 (derivação)           * PSK de 256 bits (resistência a
    "colete agora, quebre depois" de um computador quântico: mesmo que
    X25519 seja quebrado no futuro, sem o PSK as chaves não saem)

Segredos que o administrador recebe do instalador no "ID RRFS":
    ID Tox (76 hex) + chave pública L2 do servidor (64 hex) + PSK (64 hex)
  -> o cliente CONHECE a chave do servidor antes de falar (sem TOFU do
     servidor: impostor sem a chave privada não deriva as chaves).

Handshake (1 ida e volta, a cada conexão):
    C->S  hs1: e_c, AEAD(k1, S_c)  , AEAD(k2, rand)       k1 = H(dh(e_c,S_s)|psk)
    S->C  hs2: e_s, AEAD(k3, "ok")                        k2 = H(dh(S_c,S_s))
    sessão: k_c2s, k_s2c = H(ck)                          k3 = H(dh(e_s,e_c)|dh(e_s,S_c))
  Sigilo futuro: dh(e_s,e_c) usa chaves efêmeras descartadas.
  O servidor só aceita S_c de cliente autorizado (callback).

Quadros (viajam dentro do Tox, antes da fragmentação):
    0x00 | JSON                      (só hs1 / hs2 / hs_pedir)
    0x01 | ctr(8) | AEAD(corpo)       corpo = flag(1) | JSON [zlib se flag=1]
  Contador por direção com janela anti-replay (aceita fora de ordem); nonce =
  0000 | ctr. Compressão zlib só quando compensa (nunca em dados já
  comprimidos); o conteúdo é sempre autenticado antes de descomprimir.
"""

import os
import json
import time
import zlib
import hmac
import struct
import hashlib
import threading
import logging

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CK0 = hashlib.sha512(b'RRFS-L2-v1').digest()[:32]
INFO = b'RRFS-L2-v1'
log_tunel = logging.getLogger('RRFS.Tunel')
_ult_aviso = {}


def _aviso(motivo, numero):
    """Descartes viram linha no log (no máx. 1 a cada 5 s por motivo)."""
    agora = time.time()
    if agora - _ult_aviso.get(motivo, 0) > 5:
        _ult_aviso[motivo] = agora
        log_tunel.info(f"camada 2: quadro descartado ({motivo}) do par "
                       f"{numero}")


MAX_CTR = 1 << 48
JANELA = 1 << 16          # tolerância de reordenação (anti-replay)
LIMITE_DESCOMPRESSAO = 64 * 1024 * 1024
RAW = serialization.Encoding.Raw, serialization.PublicFormat.Raw


def _pub_bytes(pub):
    return pub.public_bytes(*RAW)


def _priv_bytes(priv):
    return priv.private_bytes(serialization.Encoding.Raw,
                              serialization.PrivateFormat.Raw,
                              serialization.NoEncryption())


def _dh(priv, pub_bytes):
    return priv.exchange(X25519PublicKey.from_public_bytes(pub_bytes))


def _kdf(ck, material, n=2):
    """-> n chaves de 32 bytes (a 1ª é o novo ck)."""
    out = HKDF(algorithm=hashes.SHA512(), length=32 * n, salt=ck,
               info=INFO).derive(material)
    return [out[i * 32:(i + 1) * 32] for i in range(n)]


def _nonce(ctr):
    return b'\x00\x00\x00\x00' + struct.pack('>Q', ctr)


def gerar_chaves_servidor(caminho):
    """Cria (ou lê) priv X25519 + PSK. -> (priv_bytes, pub_bytes, psk)."""
    if os.path.exists(caminho):
        with open(caminho, 'rb') as f:
            dados = f.read()
        if len(dados) == 64:
            priv = X25519PrivateKey.from_private_bytes(dados[:32])
            return dados[:32], _pub_bytes(priv.public_key()), dados[32:]
    priv = X25519PrivateKey.generate()
    pb, psk = _priv_bytes(priv), os.urandom(32)
    tmp = caminho + '.tmp'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(pb + psk)
    os.replace(tmp, caminho)
    return pb, _pub_bytes(priv.public_key()), psk


def gerar_chave_cliente(caminho):
    """-> (priv_bytes, pub_bytes)."""
    if os.path.exists(caminho):
        with open(caminho, 'rb') as f:
            dados = f.read()
        if len(dados) == 32:
            priv = X25519PrivateKey.from_private_bytes(dados)
            return dados, _pub_bytes(priv.public_key())
    priv = X25519PrivateKey.generate()
    pb = _priv_bytes(priv)
    fd = os.open(caminho + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(pb)
    os.replace(caminho + '.tmp', caminho)
    return pb, _pub_bytes(priv.public_key())


def montar_id_rrfs(tox_addr_hex, pub_l2, psk):
    return (tox_addr_hex.upper() + pub_l2.hex().upper()
            + psk.hex().upper())


def separar_id_rrfs(texto):
    """'ID RRFS' (204 hex, tolera espaços/hífens/prefixo) ->
    (tox_addr_hex, pub_l2_hex, psk_hex) ou None."""
    t = ''.join(ch for ch in (texto or '') if ch.isalnum())
    if t.upper().startswith('RRFS1'):
        t = t[5:]
    if len(t) != 204:
        return None
    try:
        int(t, 16)
    except ValueError:
        return None
    t = t.upper()
    return t[:76], t[76:140], t[140:]


class _Sessao:
    def __init__(self, k_envio, k_recebe):
        self.env = ChaCha20Poly1305(k_envio)
        self.rec = ChaCha20Poly1305(k_recebe)
        self.ctr_env = 0
        self.maximo = -1            # maior contador recebido
        self.vistos = set()         # contadores já aceitos (janela)
        self.lock = threading.Lock()

    def repetido(self, ctr):
        """Janela deslizante (como IPsec/DTLS): mensagens de threads
        diferentes chegam FORA DE ORDEM e são válidas; só duplicatas e
        contadores muito antigos são recusados."""
        return ctr in self.vistos or ctr + JANELA <= self.maximo

    def registrar(self, ctr):
        self.vistos.add(ctr)
        if ctr > self.maximo:
            self.maximo = ctr
        if len(self.vistos) > 2 * JANELA:
            corte = self.maximo - JANELA
            self.vistos = {c for c in self.vistos if c > corte}


class CamadaL2:
    """Uma instância por nó Tox. papel: 'servidor' ou 'cliente'."""

    def __init__(self, papel, priv_estatica, psk, pub_servidor=None,
                 autorizar=None):
        """
        servidor: priv_estatica = chave do servidor; autorizar(numero,
                  pub_cliente_bytes) -> bool
        cliente : priv_estatica = chave do cliente; pub_servidor obrigatório
        """
        self.papel = papel
        self.priv = X25519PrivateKey.from_private_bytes(priv_estatica)
        self.pub = _pub_bytes(self.priv.public_key())
        self.psk = psk
        self.pub_servidor = pub_servidor
        self.autorizar = autorizar
        self._sess = {}            # numero -> _Sessao
        self._pend = {}            # numero -> estado do handshake (cliente)
        self._vistos = []          # e_c já vistos (anti-replay do hs1)
        self._lock = threading.Lock()

    # ── estado ────────────────────────────────────────────
    def pronto(self, numero):
        return numero in self._sess

    def esquecer(self, numero):
        with self._lock:
            self._sess.pop(numero, None)
            self._pend.pop(numero, None)

    # ── cliente: inicia handshake ─────────────────────────
    def iniciar(self, numero):
        """-> bytes do hs1 (enviar em claro pelo Tox)."""
        e = X25519PrivateKey.generate()
        e_pub = _pub_bytes(e.public_key())
        ck, k1 = _kdf(CK0, _dh(e, self.pub_servidor) + self.psk)
        enc_s = ChaCha20Poly1305(k1).encrypt(_nonce(0), self.pub, e_pub)
        ck, k2 = _kdf(ck, _dh(self.priv, self.pub_servidor))
        enc_r = ChaCha20Poly1305(k2).encrypt(
            _nonce(0), os.urandom(16), e_pub + enc_s)
        with self._lock:
            self._pend[numero] = {'e': e, 'e_pub': e_pub, 'ck': ck}
        msg = {'tipo': 'hs1', 'e': e_pub.hex(), 's': enc_s.hex(),
               'r': enc_r.hex()}
        return b'\x00' + json.dumps(msg).encode()

    # ── servidor: responde hs1 ────────────────────────────
    def _tratar_hs1(self, numero, m):
        e_c = bytes.fromhex(m['e'])
        enc_s, enc_r = bytes.fromhex(m['s']), bytes.fromhex(m['r'])
        if len(e_c) != 32 or e_c in self._vistos:
            return None
        ck, k1 = _kdf(CK0, _dh(self.priv, e_c) + self.psk)
        s_c = ChaCha20Poly1305(k1).decrypt(_nonce(0), enc_s, e_c)
        if len(s_c) != 32:
            return None
        ck, k2 = _kdf(ck, _dh(self.priv, s_c))
        ChaCha20Poly1305(k2).decrypt(_nonce(0), enc_r, e_c + enc_s)
        if not self.autorizar or not self.autorizar(numero, s_c):
            return None
        self._vistos.append(e_c)
        del self._vistos[:-512]
        e = X25519PrivateKey.generate()
        e_pub = _pub_bytes(e.public_key())
        ck, k3 = _kdf(ck, _dh(e, e_c) + _dh(e, s_c))
        enc_ok = ChaCha20Poly1305(k3).encrypt(_nonce(0), b'ok', e_pub)
        ck, k_c2s, k_s2c = _kdf(ck, b'', 3)
        with self._lock:
            self._sess[numero] = _Sessao(k_s2c, k_c2s)
        msg = {'tipo': 'hs2', 'e': e_pub.hex(), 'r': enc_ok.hex()}
        return b'\x00' + json.dumps(msg).encode()

    def _tratar_hs2(self, numero, m):
        with self._lock:
            p = self._pend.pop(numero, None)
        if not p:
            return
        e_s = bytes.fromhex(m['e'])
        enc_ok = bytes.fromhex(m['r'])
        ck, k3 = _kdf(p['ck'], _dh(p['e'], e_s) + _dh(self.priv, e_s))
        if ChaCha20Poly1305(k3).decrypt(_nonce(0), enc_ok, e_s) != b'ok':
            return
        ck, k_c2s, k_s2c = _kdf(ck, b'', 3)
        with self._lock:
            self._sess[numero] = _Sessao(k_c2s, k_s2c)

    # ── envio ─────────────────────────────────────────────
    def selar(self, numero, msg):
        """dict -> bytes do quadro. Levanta se não há sessão."""
        if isinstance(msg, (bytes, bytearray)):
            return bytes(msg)
        s = self._sess.get(numero)
        if not s:
            raise RuntimeError('Canal seguro (camada 2) não estabelecido')
        corpo = json.dumps(msg, ensure_ascii=False,
                           separators=(',', ':')).encode('utf-8')
        flag = b'\x00'
        if len(corpo) > 200:
            comp = zlib.compress(corpo, 1)
            if len(comp) < len(corpo) * 0.9:
                corpo, flag = comp, b'\x01'
        with s.lock:
            ctr = s.ctr_env
            if ctr >= MAX_CTR:
                raise RuntimeError('Sessão esgotada; reconecte')
            s.ctr_env += 1
            ct = s.env.encrypt(_nonce(ctr), flag + corpo,
                               b'RRFS' + struct.pack('>Q', ctr))
        return b'\x01' + struct.pack('>Q', ctr) + ct

    # ── recebimento ───────────────────────────────────────
    def abrir(self, numero, bruto):
        """bytes -> (msg_dict | None, resposta_bytes | None)."""
        try:
            if not bruto:
                return None, None
            if bruto[0] == 0:
                m = json.loads(bruto[1:].decode('utf-8'))
                t = m.get('tipo')
                if t == 'hs1' and self.papel == 'servidor':
                    return None, self._tratar_hs1(numero, m)
                if t == 'hs2' and self.papel == 'cliente':
                    self._tratar_hs2(numero, m)
                    return ({'tipo': 'l2_pronto'} if self.pronto(numero)
                            else None), None
                if t == 'hs_pedir' and self.papel == 'cliente':
                    return {'tipo': 'l2_refazer'}, None
                return None, None
            if bruto[0] != 1 or len(bruto) < 25:
                return None, None
            s = self._sess.get(numero)
            if not s:
                if self.papel == 'servidor':
                    return None, b'\x00' + json.dumps(
                        {'tipo': 'hs_pedir'}).encode()
                return None, None
            ctr = struct.unpack('>Q', bruto[1:9])[0]
            with s.lock:
                if s.repetido(ctr):
                    _aviso('duplicado/antigo', numero)
                    return None, None            # replay / duplicata
            try:
                pt = s.rec.decrypt(_nonce(ctr), bruto[9:],
                                   b'RRFS' + struct.pack('>Q', ctr))
            except Exception:
                _aviso('falha de autenticação', numero)
                return None, None
            with s.lock:                         # só após autenticar
                if s.repetido(ctr):
                    return None, None
                s.registrar(ctr)
            flag, corpo = pt[:1], pt[1:]
            if flag == b'\x01':
                d = zlib.decompressobj()
                corpo = d.decompress(corpo, LIMITE_DESCOMPRESSAO)
                if d.unconsumed_tail:
                    return None, None
            return json.loads(corpo.decode('utf-8')), None
        except Exception:
            return None, None
