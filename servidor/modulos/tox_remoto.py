#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tox_remoto.py - RRFS Servidores v4.0

v4.0 (Tox é o ÚNICO canal de administração; sem painel web):
  - Tox sempre ligado (inicia com o serviço) e o firewall é garantido
    antes dele (saída UDP, TCP 53/80/443/33445; entrada 33445-33545).
  - Autorização de clientes: o PRIMEIRO cliente que parear é aceito
    automaticamente (a janela fecha); os demais ficam PENDENTES até um
    cliente já autorizado aprovar. Mensagens de quem não está
    autorizado são ignoradas.
  - RPC: mensagens 'rpc' / 'rpc_resp' (comandos do cliente) e 'evento'
    (estado empurrado só quando MUDA; 'sync' manda apenas os tópicos
    cujo hash o cliente não tem). Fim do polling de 5 s.
  - ID Tox gravado em dados/tox/tox_id.txt (mostrado pelo instalador).
Base: v3.3
Acesso remoto via protocolo Tox (libtoxcore real via ctypes).

v3.4:
  - NOVO: o servidor vira RELAY TCP do Tox (porta 33445/TCP, config
    'relay_tcp_ativo' / 'relay_tcp_porta') e já é nó DHT/bootstrap
    (UDP 33445-33545). Clientes pareados registram o servidor como
    relay: a conexão não depende só dos nós públicos.
  - NOVO: a dica de rede inclui IPs GLOBAIS (IPv6/IPv4 público) e a
    porta TCP do relay; vale p/ Starlink (IPv6 sem CGNAT).
  - NOVO: últimos IPs conhecidos dos clientes ficam salvos em
    dados/tox/pares_conhecidos.json e são reaplicados na partida,
    antes mesmo dos nós públicos.

v3.3:
  - NOVO (rota mais próxima): o servidor anuncia ao cliente seus IPs
    de LAN + chave DHT + porta UDP ("dica_rede"); o cliente faz
    bootstrap direto nesses IPs. Na mesma rede o Tox passa a usar UDP
    direto na LAN MESMO COM INTERNET (antes caía em relay TCP distante
    ou em hairpin NAT). Fora da LAN nada muda. O servidor também usa
    a dica enviada pelo cliente (via de mão dupla).
  - NOVO: bootstrap otimizado por latência (nós/relays mais próximos
    primeiro; só os relays TCP mais rápidos são registrados).
  - NOVO: re-tentativa periódica da rota direta enquanto o amigo está
    só via relay TCP; status da rota exposto ao painel.
  - Regra UFW de entrada UDP 33445-33545 agora vale para qualquer
    interface (necessário p/ clientes da LAN em outra NIC).
  - CORRIGIDO (Cockpit): o Cockpit derruba a sessão de login se o
    WebSocket não abre em ~30 s; pelo Tox a página demora mais que
    isso. O servidor agora "segura" a sessão localmente (WebSocket
    local, sem latência) logo após o login, até o navegador abrir o
    dele. Log de diagnóstico dos logins/WebSockets.

v3.2:
  - NOVO: túnel TCP genérico pelo Tox (tcp_abrir / tcp_dados /
    tcp_fechar). Serve para:
      * "porta externa": qualquer serviço (Winbox/MikroTik 8291, RDP,
        VNC, SSH nativo, banco de dados...) pode ser liberado; o cliente
        abre 127.0.0.1:<porta_cliente> e o tráfego vai cru até o destino.
      * WebSocket: páginas web (KasmVNC, noVNC, terminais web...) agora
        funcionam pelo proxy HTTP (o túnel faz o handshake de upgrade).
  - Novo tipo de serviço 'tcp' (só túnel, sem página web).
  - Serviços ganham 'porta_externa' (bool) e 'porta_cliente' (int).
  - Túneis são fechados quando o serviço é desativado/editado/removido
    ou o amigo desconecta.

v3.1:
  - UFW: regras de saída nas bridges do Docker (Tox:docker:<iface>).
  - Cancelar uma requisição FECHA o socket do backend; limite de
    conexões por serviço 8 -> 24.
  - descobrir_portas() e testar_servico().

v3.0 (correções do proxy HTTP): requisições processadas uma única vez,
read1(), Content-Length conferido, Origin/Referer/Location/Set-Cookie
reescritos, hosts candidatos para o backend.
"""

import os
import re
import ssl
import json
import hashlib
import math
import time
import uuid
import base64
import struct
import socket
import secrets
import tempfile
import ipaddress
import logging
import threading
import queue
import http.client
import urllib.request
from urllib.parse import quote, urlsplit
import ctypes
import ctypes.util
from datetime import datetime

from modulos.utils import executar_comando
from modulos.cripto_l2 import (CamadaL2, gerar_chaves_servidor,
                                montar_id_rrfs)
from modulos.farol_lan import FarolServidor, PORTA_FAROL

try:
    import paramiko
    PARAMIKO_OK = True
except ImportError:
    PARAMIKO_OK = False

logger = logging.getLogger('RRFS.Tox')
log_tunel = logging.getLogger('RRFS.Tunel')   # dados/logs/tuneis.log

# ── constantes do protocolo ────────────────────────────────
TOX_ADDRESS_SIZE        = 38
TOX_PUBLIC_KEY_SIZE     = 32
TOX_SAVEDATA_TYPE_NONE  = 0
TOX_SAVEDATA_TYPE_SAVE  = 1
PACOTE_ID_DADOS         = 160      # faixa lossless customizada 160-191
MAX_FRAGMENTO           = 1200     # < 1373 (limite do Tox)
MAX_FRAGMENTOS_MSG      = 4000
ERRO_SENDQ              = 7        # TOX_ERR_FRIEND_CUSTOM_PACKET_SENDQ
TIMEOUT_FRAGMENTOS      = 600      # s SEM progresso p/ descartar parcial

ESPERA_MIN_FILA_CHEIA = 0.05
ESPERA_MAX_FILA_CHEIA = 0.5

# ── streaming HTTP ──────────────────────────────────────────
TAM_BLOCO_STREAM          = 128 * 1024
TIMEOUT_CONECTAR_BACKEND  = 8
TIMEOUT_ESPERAR_CABECALHOS = 120
TIMEOUT_LEITURA_SEM_DADOS  = 90
TAM_MAX_CORPO_DISCO        = 10 * 1024 ** 3
MAX_REQS_SIMULTANEAS_POR_AMIGO = 100

MAX_CONEXOES_SIMULTANEAS_POR_SERVICO = 24
TIMEOUT_ESPERAR_VAGA_CONEXAO         = 60
RETRY_CONEXAO_RECUSADA               = 6
RETRY_CONEXAO_ESPERAS                = (0.1, 0.2, 0.4, 0.8, 1.5, 2.5)

# ── túneis TCP ──────────────────────────────────────────────
TAM_BLOCO_TUNEL              = 32 * 1024
MAX_TUNEIS_POR_AMIGO         = 64
PORTA_RESERVADA_CLIENTE      = 2100     # painel do cliente

PORTA_RELAY_TCP  = 33445        # relay TCP do próprio servidor
PORTA_UDP_INICIO = 33445
PORTA_UDP_FIM    = 33545

TIPOS_SERVICO = ('http', 'ssh', 'tcp')

# ── rota mais próxima ───────────────────────────────────────
DICA_REDE_INTERVALO   = 12      # s entre re-tentativas (amigo só via TCP)
BOOT_TIMEOUT_RTT      = 1.5     # s p/ medir latência de cada nó
BOOT_MAX_RELAYS_TCP   = 8       # relays TCP (os de menor latência)
BOOT_MAX_WORKERS      = 24

# ── sessão Cockpit ──────────────────────────────────────────
SEGURAR_SESSAO_S      = 150     # s máx. segurando o WebSocket local
SEGURAR_APOS_NAVEGADOR_S = 12   # s após o WS do navegador abrir

RE_IFACE = re.compile(r'^[A-Za-z0-9_.:-]{1,15}$')
RE_NOME  = re.compile(r'^[^\x00-\x1f\x7f<>"\'`\\/|;&$]{1,60}$')
RE_HEX64 = re.compile(r'^[0-9A-Fa-f]{64}$')
RE_ADDR  = re.compile(r'^[0-9A-Fa-f]{76}$')

_SAFE_CAMINHO = "/%:@!$&'()*+,;="
_SAFE_QUERY   = "%:@!$&'()*+,;=/?~"

_LIB = None
_cache_ips = {'ts': 0, 'ips': {'127.0.0.1'}}


# ══════════════════════════════════════════════════════════
# HELPERS DO PROXY
# ══════════════════════════════════════════════════════════

def _normalizar_caminho_http(caminho):
    """Percent-encoding correto do caminho (sem dupla codificação)."""
    if not caminho:
        return '/'
    partes = caminho.split('?', 1)
    seguro = quote(partes[0], safe=_SAFE_CAMINHO)
    if not seguro.startswith('/'):
        seguro = '/' + seguro
    if len(partes) == 2:
        seguro += '?' + quote(partes[1], safe=_SAFE_QUERY)
    return seguro


def _sanitizar_valor_cabecalho(valor):
    return str(valor).replace('\r', '').replace('\n', '')


def _ips_locais():
    """IPv4 desta máquina (cache de 60s)."""
    if time.time() - _cache_ips['ts'] < 60:
        return _cache_ips['ips']
    ips = {'127.0.0.1'}
    try:
        r = executar_comando(
            "ip -4 -o addr show 2>/dev/null | awk '{print $4}' | "
            "cut -d/ -f1", timeout=5
        )
        if r['sucesso']:
            for l in r['saida'].splitlines():
                l = l.strip()
                if l:
                    ips.add(l)
    except Exception as e:
        logger.error(f"_ips_locais: {e}")
    _cache_ips['ts'] = time.time()
    _cache_ips['ips'] = ips
    return ips


def _reescrever_location(valor, hosts_backend):
    """Redirect absoluto para o backend vira caminho relativo (assim
    continua passando pelo proxy)."""
    try:
        p = urlsplit(valor)
        if (p.scheme in ('http', 'https') and p.hostname and
                p.hostname.lower() in hosts_backend):
            rel = p.path or '/'
            if p.query:
                rel += '?' + p.query
            if p.fragment:
                rel += '#' + p.fragment
            return rel
    except Exception:
        pass
    return valor


def _ajustar_set_cookie(valor):
    """O navegador acessa por http://s-<id>.localhost: Domain do
    backend, Secure e SameSite=None fariam o cookie ser rejeitado."""
    v = re.sub(r';\s*Domain=[^;]*', '', valor, flags=re.I)
    v = re.sub(r';\s*Secure\s*(?=;|$)', '', v, flags=re.I)
    v = re.sub(r'(;\s*SameSite=)None', r'\1Lax', v, flags=re.I)
    return v


_IFACES_IGNORAR = ('lo', 'docker', 'br-', 'veth', 'virbr', 'tun', 'tap',
                   'wg', 'zt', 'tailscale', 'cni', 'flannel', 'kube')


def _ip_lan_valido(ip):
    """IPv4 privado de LAN (RFC1918/CGNAT), nunca loopback/link-local/
    multicast/público. Evita usar a dica para fazer a máquina sondar
    endereços arbitrários."""
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    if a.version != 4:
        return False
    if (a.is_loopback or a.is_link_local or a.is_multicast or
            a.is_unspecified or a.is_reserved):
        return False
    return a.is_private or a in ipaddress.ip_network('100.64.0.0/10')


def _ip_global_valido(ip):
    """IP público (IPv6 global ou IPv4 público)."""
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    return bool(a.is_global and not a.is_multicast)


def _ips_globais_anuncio():
    """IPs globais desta máquina (IPv6 estáveis + IPv4 público)."""
    ips = []
    try:
        for fam in ('-6', '-4'):
            r = executar_comando(
                f"ip {fam} -o addr show scope global 2>/dev/null", timeout=5
            )
            if not r['sucesso']:
                continue
            for l in r['saida'].splitlines():
                partes = l.split()
                if len(partes) < 4 or partes[1].startswith(_IFACES_IGNORAR):
                    continue
                if 'temporary' in l or 'deprecated' in l:
                    continue
                ip = partes[3].split('/')[0]
                if _ip_global_valido(ip) and ip not in ips:
                    ips.append(ip)
    except Exception as e:
        logger.error(f"_ips_globais_anuncio: {e}")
    return ips[:6]


def _ips_lan_anuncio():
    """IPv4 de LAN desta máquina (sem docker/bridges/VPN)."""
    ips = []
    try:
        r = executar_comando(
            "ip -4 -o addr show scope global 2>/dev/null | "
            "awk '{print $2, $4}'", timeout=5
        )
        if r['sucesso']:
            for l in r['saida'].splitlines():
                partes = l.split()
                if len(partes) < 2:
                    continue
                nome, cidr = partes[0], partes[1]
                if nome.startswith(_IFACES_IGNORAR):
                    continue
                ip = cidr.split('/')[0]
                if _ip_lan_valido(ip) and ip not in ips:
                    ips.append(ip)
    except Exception as e:
        logger.error(f"_ips_lan_anuncio: {e}")
    return ips[:6]


def medir_latencia_nos(nos, timeout=BOOT_TIMEOUT_RTT):
    """Mede o tempo de conexão TCP a cada nó (em paralelo). Retorna
    lista de (rtt_ms|None, nó) ordenada: menor latência primeiro,
    inalcançáveis por último."""
    resultados = {}
    lock = threading.Lock()
    fila = list(enumerate(nos))

    def trabalhador():
        while True:
            with lock:
                if not fila:
                    return
                i, no = fila.pop()
            rtt = None
            try:
                tcp = int((no.get('tcp_ports') or [no['porta']])[0])
                t0 = time.time()
                c = socket.create_connection((no['ip'], tcp),
                                             timeout=timeout)
                rtt = (time.time() - t0) * 1000.0
                c.close()
            except Exception:
                rtt = None
            with lock:
                resultados[i] = rtt

    ths = [threading.Thread(target=trabalhador, daemon=True)
           for _ in range(min(BOOT_MAX_WORKERS, max(1, len(nos))))]
    for t in ths:
        t.start()
    for t in ths:
        t.join(timeout * 4 + 5)
    out = [(resultados.get(i), no) for i, no in enumerate(nos)]
    out.sort(key=lambda x: (x[0] is None, x[0] if x[0] is not None
                            else 0))
    return out


def _quadro_ws_texto(texto):
    """Quadro WebSocket de TEXTO mascarado (cliente -> servidor)."""
    dados = texto.encode('utf-8')
    n = len(dados)
    cab = bytearray([0x81])
    if n < 126:
        cab.append(0x80 | n)
    elif n < 65536:
        cab.append(0x80 | 126)
        cab += struct.pack('>H', n)
    else:
        cab.append(0x80 | 127)
        cab += struct.pack('>Q', n)
    mascara = os.urandom(4)
    cab += mascara
    return bytes(cab) + bytes(b ^ mascara[i % 4]
                              for i, b in enumerate(dados))


def carregar_libtoxcore():
    global _LIB
    if _LIB is not None:
        return _LIB
    nomes = ["libtoxcore.so", "libtoxcore.so.2",
             "libtoxcore.so.1", "libtoxcore.so.0"]
    caminho = ctypes.util.find_library("toxcore")
    if caminho:
        nomes.insert(0, caminho)
    erro_final = None
    for nome in nomes:
        try:
            _LIB = ctypes.CDLL(nome)
            _configurar_assinaturas(_LIB)
            return _LIB
        except (OSError, AttributeError) as e:
            _LIB = None
            erro_final = e
    raise RuntimeError(
        f"libtoxcore não encontrada/compatível: {erro_final}"
    )


def _configurar_assinaturas(lib):
    vp   = ctypes.c_void_p
    ci   = ctypes.c_int
    u8p  = ctypes.POINTER(ctypes.c_uint8)
    u32  = ctypes.c_uint32
    u16  = ctypes.c_uint16
    st   = ctypes.c_size_t
    cb   = ctypes.c_bool
    cp   = ctypes.c_char_p
    eri  = ctypes.POINTER(ci)

    def fn(nome, restype, argtypes):
        f = getattr(lib, nome)
        f.restype, f.argtypes = restype, argtypes

    fn('tox_options_new', vp, [eri])
    fn('tox_options_free', None, [vp])
    fn('tox_options_set_ipv6_enabled', None, [vp, cb])
    fn('tox_options_set_udp_enabled', None, [vp, cb])
    fn('tox_options_set_local_discovery_enabled', None, [vp, cb])
    fn('tox_options_set_savedata_type', None, [vp, ci])
    fn('tox_options_set_savedata_data', None, [vp, u8p, st])
    fn('tox_new', vp, [vp, eri])
    fn('tox_kill', None, [vp])
    fn('tox_bootstrap', cb, [vp, cp, u16, u8p, eri])
    fn('tox_add_tcp_relay', cb, [vp, cp, u16, u8p, eri])
    fn('tox_iteration_interval', u32, [vp])
    fn('tox_iterate', None, [vp, vp])
    fn('tox_self_get_address', None, [vp, u8p])
    fn('tox_self_set_nospam', None, [vp, u32])
    fn('tox_self_get_connection_status', ci, [vp])
    fn('tox_get_savedata_size', st, [vp])
    fn('tox_get_savedata', None, [vp, u8p])
    fn('tox_friend_add', u32, [vp, u8p, u8p, st, eri])
    fn('tox_friend_add_norequest', u32, [vp, u8p, eri])
    fn('tox_friend_delete', cb, [vp, u32, eri])
    fn('tox_friend_get_public_key', cb, [vp, u32, u8p, eri])
    fn('tox_friend_send_lossless_packet', cb, [vp, u32, u8p, st, eri])
    fn('tox_self_get_friend_list_size', st, [vp])
    fn('tox_self_get_friend_list', None, [vp, ctypes.POINTER(u32)])
    fn('tox_callback_self_connection_status', None, [vp, vp])
    fn('tox_callback_friend_request', None, [vp, vp])
    fn('tox_callback_friend_connection_status', None, [vp, vp])
    fn('tox_callback_friend_lossless_packet', None, [vp, vp])

    # opcionais (versões antigas da lib podem não ter): sem elas a
    # rota direta na LAN é só desativada, o resto continua igual.
    for nome, rt, at in (
            ('tox_options_set_tcp_port', None, [vp, u16]),
            ('tox_self_get_dht_id', None, [vp, u8p]),
            ('tox_self_get_udp_port', u16, [vp, eri])):
        try:
            f = getattr(lib, nome)
            f.restype, f.argtypes = rt, at
        except AttributeError:
            logger.warning(f"libtoxcore sem {nome}: rota LAN limitada")


# ══════════════════════════════════════════════════════════
# NÓ TOX (baixo nível)
# ══════════════════════════════════════════════════════════

class _NoTox:
    """Identidade Tox. A libtoxcore NÃO é thread-safe: toda chamada
    passa pela mesma RLock. Despacho de mensagens é SEQUENCIAL."""

    def __init__(self, caminho_savedata, cb_pedido, cb_mensagem,
                 cb_amigo, log_fn, tcp_porta=0, l2=None):
        self.lib       = carregar_libtoxcore()
        self.caminho   = caminho_savedata
        self.cb_pedido = cb_pedido
        self.cb_msg    = cb_mensagem
        self.cb_amigo  = cb_amigo
        self.log       = log_fn
        self.tox       = None
        self._rodando  = False
        self._trava    = threading.RLock()
        self._amigos   = {}
        self._frag     = {}
        self._refs     = []
        self._fila_msgs = queue.Queue()
        self.l2        = l2          # camada 2 de criptografia (v4.1)
        self._tcp_pedida = int(tcp_porta or 0)
        self.tcp_porta  = 0          # porta TCP efetiva do relay (0=off)
        self._criar_tox()

    def _criar_tox(self):
        with self._trava:
            erro = ctypes.c_int(0)
            op = self.lib.tox_options_new(ctypes.byref(erro))
            if not op:
                raise RuntimeError("Falha ao criar Tox_Options")
            self.lib.tox_options_set_ipv6_enabled(op, True)
            self.lib.tox_options_set_udp_enabled(op, True)
            self.lib.tox_options_set_local_discovery_enabled(op, True)

            buf_save = None
            if os.path.exists(self.caminho):
                with open(self.caminho, 'rb') as f:
                    dados = f.read()
                if dados:
                    self.lib.tox_options_set_savedata_type(
                        op, TOX_SAVEDATA_TYPE_SAVE
                    )
                    buf_save = (ctypes.c_uint8 * len(dados)
                                ).from_buffer_copy(dados)
                    self.lib.tox_options_set_savedata_data(
                        op, buf_save, len(dados)
                    )
            if buf_save is None:
                self.lib.tox_options_set_savedata_type(
                    op, TOX_SAVEDATA_TYPE_NONE
                )

            e2 = ctypes.c_int(0)
            if self._tcp_pedida:
                try:
                    self.lib.tox_options_set_tcp_port(op, self._tcp_pedida)
                except AttributeError:
                    self._tcp_pedida = 0
            self.tox = self.lib.tox_new(op, ctypes.byref(e2))
            if self.tox and self._tcp_pedida:
                self.tcp_porta = self._tcp_pedida
            elif not self.tox and self._tcp_pedida:
                # porta TCP ocupada/inválida: sobe sem o relay
                logger.warning(f"tox: relay TCP {self._tcp_pedida} "
                               f"indisponível (código {e2.value}); "
                               f"iniciando sem relay")
                self.lib.tox_options_set_tcp_port(op, 0)
                e2 = ctypes.c_int(0)
                self.tox = self.lib.tox_new(op, ctypes.byref(e2))
            self.lib.tox_options_free(op)
            if not self.tox:
                raise RuntimeError(
                    f"Falha ao criar instância Tox (código {e2.value})"
                )
            self._registrar_callbacks()
            self._carregar_amigos()
            self._salvar_sem_trava()
        self.log(f"Identidade pronta: {self.endereco_hex()[:16]}...")

    def _registrar_callbacks(self):
        vp  = ctypes.c_void_p
        u8p = ctypes.POINTER(ctypes.c_uint8)
        CB_SELF = ctypes.CFUNCTYPE(None, vp, ctypes.c_int, vp)
        CB_REQ  = ctypes.CFUNCTYPE(None, vp, u8p, u8p,
                                   ctypes.c_size_t, vp)
        CB_CONN = ctypes.CFUNCTYPE(None, vp, ctypes.c_uint32,
                                   ctypes.c_int, vp)
        CB_PKT  = ctypes.CFUNCTYPE(None, vp, ctypes.c_uint32, u8p,
                                   ctypes.c_size_t, vp)

        def ao_rede(tox, status, ud):
            nomes = {0: 'Offline', 1: 'Conectado (TCP)',
                     2: 'Conectado (UDP)'}
            self.log(f"Rede Tox: {nomes.get(status, status)}")

        def ao_pedido(tox, chave_ptr, msg_ptr, tam, ud):
            try:
                chave = bytes(ctypes.cast(
                    chave_ptr,
                    ctypes.POINTER(ctypes.c_uint8 * TOX_PUBLIC_KEY_SIZE)
                ).contents)
                texto = ''
                if tam and msg_ptr:
                    n = min(int(tam), 200)
                    texto = bytes(ctypes.cast(
                        msg_ptr, ctypes.POINTER(ctypes.c_uint8 * n)
                    ).contents).decode('utf-8', errors='replace')
                self.cb_pedido(chave, texto)
            except Exception as e:
                logger.error(f"tox ao_pedido: {e}")

        def ao_amigo(tox, numero, status, ud):
            self._amigos.setdefault(numero, {})['status'] = status
            try:
                self.cb_amigo(numero, status)
            except Exception as e:
                logger.error(f"tox ao_amigo: {e}")

        def ao_pacote(tox, numero, dados_ptr, tam, ud):
            try:
                bruto = bytes(ctypes.cast(
                    dados_ptr, ctypes.POINTER(ctypes.c_uint8 * tam)
                ).contents)
            except Exception:
                return
            self._fragmento(numero, bruto)

        self._c1 = CB_SELF(ao_rede)
        self._c2 = CB_REQ(ao_pedido)
        self._c3 = CB_CONN(ao_amigo)
        self._c4 = CB_PKT(ao_pacote)
        self._refs = [self._c1, self._c2, self._c3, self._c4]

        L = self.lib
        L.tox_callback_self_connection_status(self.tox, self._c1)
        L.tox_callback_friend_request(self.tox, self._c2)
        L.tox_callback_friend_connection_status(self.tox, self._c3)
        L.tox_callback_friend_lossless_packet(self.tox, self._c4)

    def _carregar_amigos(self):
        tam = self.lib.tox_self_get_friend_list_size(self.tox)
        if tam == 0:
            return
        buf = (ctypes.c_uint32 * tam)()
        self.lib.tox_self_get_friend_list(self.tox, buf)
        for numero in buf:
            e = ctypes.c_int(0)
            kb = (ctypes.c_uint8 * TOX_PUBLIC_KEY_SIZE)()
            ok = self.lib.tox_friend_get_public_key(
                self.tox, numero, kb, ctypes.byref(e)
            )
            self._amigos[numero] = {
                'chave_publica': bytes(kb).hex().upper() if ok else '',
                'status': 0
            }

    # ── fragmentação ────────────────────────────────────────

    def _fragmento(self, numero, bruto):
        if len(bruto) < 9 or bruto[0] != PACOTE_ID_DADOS:
            return
        frame_id = bruto[1:5]
        idx   = struct.unpack('>H', bruto[5:7])[0]
        total = struct.unpack('>H', bruto[7:9])[0]
        if total < 1 or total > MAX_FRAGMENTOS_MSG or idx >= total:
            return
        k = (numero, frame_id)
        reg = self._frag.setdefault(
            k, {'t': time.time(), 'total': total, 'partes': {}}
        )
        if reg['total'] != total:
            self._frag.pop(k, None)
            return
        reg['t'] = time.time()      # v3.0: renova a cada fragmento
        reg['partes'][idx] = bruto[9:]
        if len(reg['partes']) < total:
            return
        completo = b''.join(reg['partes'][i] for i in range(total))
        self._frag.pop(k, None)
        self._fila_msgs.put((numero, completo))

    def _limpar_fragmentos(self):
        agora = time.time()
        for k in [k for k, v in self._frag.items()
                  if agora - v['t'] > TIMEOUT_FRAGMENTOS]:
            self._frag.pop(k, None)

    def enviar(self, numero, mensagem, cancelado=None):
        """Fragmenta e envia via pacotes lossless (confiável e
        ordenado). Fila cheia = espera (backpressure). Só levanta
        exceção se o amigo desconectar ou 'cancelado' for sinalizado;
        o chamador DEVE abortar a operação nesse caso."""
        if self._amigos.get(numero, {}).get('status', 0) == 0:
            raise RuntimeError('Amigo desconectado')
        bruto = self.l2.selar(numero, mensagem)   # v4.1: camada 2
        fid   = secrets.token_bytes(4)
        total = max(1, math.ceil(len(bruto) / MAX_FRAGMENTO))
        if total > MAX_FRAGMENTOS_MSG:
            raise RuntimeError('Mensagem grande demais (ajuste '
                              'TAM_BLOCO_STREAM)')
        for idx in range(total):
            pedaco = bruto[idx * MAX_FRAGMENTO:(idx + 1) * MAX_FRAGMENTO]
            pkt = (bytes([PACOTE_ID_DADOS]) + fid +
                   struct.pack('>H', idx) + struct.pack('>H', total) +
                   pedaco)
            buf = (ctypes.c_uint8 * len(pkt)).from_buffer_copy(pkt)
            tentativas = 0
            while True:
                if cancelado is not None and cancelado.is_set():
                    raise RuntimeError('Cancelado pelo cliente')
                erro = ctypes.c_int(0)
                with self._trava:
                    if not self.tox:
                        raise RuntimeError('Tox parado')
                    ok = self.lib.tox_friend_send_lossless_packet(
                        self.tox, numero, buf, len(pkt),
                        ctypes.byref(erro)
                    )
                if ok:
                    break
                if erro.value == ERRO_SENDQ:
                    if self._amigos.get(numero, {}).get(
                            'status', 0) == 0:
                        raise RuntimeError(
                            'Amigo desconectou durante o envio'
                        )
                    tentativas += 1
                    time.sleep(min(
                        ESPERA_MIN_FILA_CHEIA * (1 + tentativas // 10),
                        ESPERA_MAX_FILA_CHEIA
                    ))
                    continue
                raise RuntimeError(
                    f'Falha ao enviar pacote Tox (código {erro.value})'
                )

    # ── loops ─────────────────────────────────────────────

    def iniciar_loop(self):
        self._rodando = True
        threading.Thread(target=self._loop, daemon=True,
                         name='Tox-Loop').start()
        threading.Thread(target=self._loop_salvar, daemon=True,
                         name='Tox-Save').start()
        threading.Thread(target=self._loop_mensagens, daemon=True,
                         name='Tox-Dispatch').start()

    def _loop(self):
        ult_limpeza = time.time()
        while self._rodando:
            with self._trava:
                if not self._rodando or not self.tox:
                    break
                self.lib.tox_iterate(self.tox, None)
                intervalo = self.lib.tox_iteration_interval(self.tox)
            if time.time() - ult_limpeza > 15:
                self._limpar_fragmentos()
                ult_limpeza = time.time()
            time.sleep(max(intervalo, 10) / 1000.0)

    def _loop_mensagens(self):
        while self._rodando:
            try:
                numero, bruto = self._fila_msgs.get(timeout=1)
            except queue.Empty:
                continue
            try:
                # v4.1: decifra a camada 2 (única porta de entrada)
                msg, resp = self.l2.abrir(numero, bruto)
                if resp is not None:
                    try:
                        self.enviar(numero, resp)
                    except Exception as e:
                        logger.error(f"tox l2 resposta: {e}")
                if msg is None:
                    continue
                self.cb_msg(numero, msg)
            except Exception as e:
                logger.error(f"tox despacho mensagem: {e}")

    def _loop_salvar(self):
        while self._rodando:
            for _ in range(20):
                if not self._rodando:
                    return
                time.sleep(1)
            try:
                self.salvar()
            except Exception as e:
                logger.error(f"tox salvar periódico: {e}")

    # ── bootstrap ─────────────────────────────────────────

    def bootstrap(self, nos):
        ok_total = 0
        for no in nos:
            try:
                chave = bytes.fromhex(no['chave_publica'])
                if len(chave) != TOX_PUBLIC_KEY_SIZE:
                    continue
                buf = (ctypes.c_uint8 * len(chave)).from_buffer_copy(chave)
                host = no['ip'].encode()
                with self._trava:
                    if not self.tox:
                        return ok_total
                    e = ctypes.c_int(0)
                    if self.lib.tox_bootstrap(
                            self.tox, host, int(no['porta']),
                            buf, ctypes.byref(e)):
                        ok_total += 1
                    tcp = int((no.get('tcp_ports') or [no['porta']])[0])
                    e2 = ctypes.c_int(0)
                    self.lib.tox_add_tcp_relay(
                        self.tox, host, tcp, buf, ctypes.byref(e2)
                    )
            except Exception as e:
                logger.error(f"tox bootstrap {no.get('ip')}: {e}")
        return ok_total

    def bootstrap_otimizado(self, nos):
        """Mede a latência dos nós e registra primeiro os mais
        próximos. UDP: todos (ordenados). Relays TCP: só os
        BOOT_MAX_RELAYS_TCP mais rápidos (se nenhum respondeu, todos)."""
        if not nos:
            return 0
        medidos = medir_latencia_nos(nos)
        vivos = [(r, n) for r, n in medidos if r is not None]
        ordenados = [n for _, n in medidos]
        ok_total = 0
        relays_ok = set(id(n) for _, n in vivos[:BOOT_MAX_RELAYS_TCP])
        for no in ordenados:
            try:
                chave = bytes.fromhex(no['chave_publica'])
                if len(chave) != TOX_PUBLIC_KEY_SIZE:
                    continue
                buf = (ctypes.c_uint8 * len(chave)).from_buffer_copy(chave)
                host = no['ip'].encode()
                with self._trava:
                    if not self.tox:
                        return ok_total
                    e = ctypes.c_int(0)
                    if self.lib.tox_bootstrap(
                            self.tox, host, int(no['porta']),
                            buf, ctypes.byref(e)):
                        ok_total += 1
                    if not vivos or id(no) in relays_ok:
                        tcp = int((no.get('tcp_ports')
                                   or [no['porta']])[0])
                        e2 = ctypes.c_int(0)
                        self.lib.tox_add_tcp_relay(
                            self.tox, host, tcp, buf, ctypes.byref(e2))
            except Exception as ex:
                logger.error(f"tox bootstrap_otimizado {no.get('ip')}: {ex}")
        if vivos:
            self.log("Bootstrap otimizado: mais próximo "
                     f"{vivos[0][1]['ip']} ({vivos[0][0]:.0f} ms), "
                     f"{len(vivos)}/{len(nos)} nós respondem")
        return ok_total

    def dht_id_hex(self):
        try:
            buf = (ctypes.c_uint8 * TOX_PUBLIC_KEY_SIZE)()
            with self._trava:
                if not self.tox:
                    return ''
                self.lib.tox_self_get_dht_id(self.tox, buf)
            return bytes(buf).hex().upper()
        except AttributeError:
            return ''

    def porta_udp(self):
        try:
            e = ctypes.c_int(0)
            with self._trava:
                if not self.tox:
                    return 0
                return int(self.lib.tox_self_get_udp_port(
                    self.tox, ctypes.byref(e)))
        except AttributeError:
            return 0

    def aplicar_dica_lan(self, ips, porta, dht_hex,
                         ips_globais=(), tcp_porta=0):
        """Bootstrap direto (UDP) em IPs de LAN/globais do par e, se ele
        informou a porta TCP, registra-o também como relay TCP."""
        try:
            chave = bytes.fromhex(dht_hex)
            if len(chave) != TOX_PUBLIC_KEY_SIZE:
                return 0
            porta = int(porta)
            if not 1024 <= porta <= 65535:
                return 0
            tcp_porta = int(tcp_porta or 0)
        except (ValueError, TypeError):
            return 0
        alvos = ([i for i in list(ips)[:6] if _ip_lan_valido(i)] +
                 [i for i in list(ips_globais)[:6] if _ip_global_valido(i)])
        n = 0
        for ip in alvos:
            try:
                buf = (ctypes.c_uint8 * len(chave)).from_buffer_copy(chave)
                with self._trava:
                    if not self.tox:
                        return n
                    e = ctypes.c_int(0)
                    if self.lib.tox_bootstrap(
                            self.tox, str(ip).encode(), porta,
                            buf, ctypes.byref(e)):
                        n += 1
                    if 1024 <= tcp_porta <= 65535:
                        e2 = ctypes.c_int(0)
                        self.lib.tox_add_tcp_relay(
                            self.tox, str(ip).encode(), tcp_porta,
                            buf, ctypes.byref(e2))
            except Exception as ex:
                logger.error(f"tox aplicar_dica {ip}: {ex}")
        return n

    def status_amigo(self, numero):
        return self._amigos.get(numero, {}).get('status', 0)

    # ── persistência ──────────────────────────────────────

    def salvar(self):
        with self._trava:
            self._salvar_sem_trava()

    def _salvar_sem_trava(self):
        if not self.tox:
            return
        tam = self.lib.tox_get_savedata_size(self.tox)
        buf = (ctypes.c_uint8 * tam)()
        self.lib.tox_get_savedata(self.tox, buf)
        tmp = self.caminho + '.tmp'
        with open(tmp, 'wb') as f:
            f.write(bytes(buf))
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.caminho)

    # ── consultas / ações ─────────────────────────────────

    def endereco_hex(self):
        buf = (ctypes.c_uint8 * TOX_ADDRESS_SIZE)()
        with self._trava:
            if not self.tox:
                return ''
            self.lib.tox_self_get_address(self.tox, buf)
        return bytes(buf).hex().upper()

    def status_rede(self):
        with self._trava:
            if not self.tox:
                return 0
            return self.lib.tox_self_get_connection_status(self.tox)

    def renovar_nospam(self):
        novo = struct.unpack('>I', secrets.token_bytes(4))[0]
        with self._trava:
            self.lib.tox_self_set_nospam(self.tox, novo)
        self.salvar()
        return self.endereco_hex()

    def aceitar_chave(self, chave_bytes):
        buf = (ctypes.c_uint8 * TOX_PUBLIC_KEY_SIZE
               ).from_buffer_copy(chave_bytes)
        erro = ctypes.c_int(0)
        with self._trava:
            numero = self.lib.tox_friend_add_norequest(
                self.tox, buf, ctypes.byref(erro)
            )
        if erro.value != 0:
            return None, erro.value
        self._amigos[numero] = {
            'chave_publica': chave_bytes.hex().upper(), 'status': 0
        }
        self.salvar()
        return numero, 0

    def adicionar_por_endereco(self, endereco_bytes, mensagem):
        ab = (ctypes.c_uint8 * TOX_ADDRESS_SIZE
              ).from_buffer_copy(endereco_bytes)
        m  = mensagem.encode('utf-8')[:200] or b'RRFS'
        mb = (ctypes.c_uint8 * len(m)).from_buffer_copy(m)
        erro = ctypes.c_int(0)
        with self._trava:
            numero = self.lib.tox_friend_add(
                self.tox, ab, mb, len(m), ctypes.byref(erro)
            )
        if erro.value != 0:
            return None, erro.value
        self._amigos[numero] = {
            'chave_publica': endereco_bytes[:32].hex().upper(),
            'status': 0
        }
        self.salvar()
        return numero, 0

    def listar_amigos(self):
        return [{
            'numero': n,
            'chave_publica': i.get('chave_publica', ''),
            'conectado': i.get('status', 0) != 0,
            'rota': {0: 'offline', 1: 'relay TCP',
                     2: 'UDP direto'}.get(i.get('status', 0), '?')
        } for n, i in sorted(self._amigos.items())]

    def remover_amigo(self, numero):
        erro = ctypes.c_int(0)
        with self._trava:
            if self.tox:
                self.lib.tox_friend_delete(
                    self.tox, numero, ctypes.byref(erro)
                )
        self._amigos.pop(numero, None)
        self.salvar()

    def parar(self):
        self._rodando = False
        with self._trava:
            if self.tox:
                try:
                    self._salvar_sem_trava()
                except Exception as e:
                    logger.error(f"tox parar/salvar: {e}")
                self.lib.tox_kill(self.tox)
                self.tox = None


# ══════════════════════════════════════════════════════════
# GERENCIADOR (integração com o painel RRFS)
# ══════════════════════════════════════════════════════════

class ToxManager:

    def __init__(self, base_dir):
        self.base_dir = base_dir
        self.dir      = os.path.join(base_dir, 'dados', 'tox')
        self.cfg_path = os.path.join(self.dir, 'config.json')
        self.nos_path = os.path.join(self.dir, 'nos_bootstrap.json')
        self.save_path = os.path.join(self.dir, 'identidade.tox')
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        os.makedirs(self._tmp_dir(), mode=0o700, exist_ok=True)

        self._fw       = None
        self._no       = None
        self._lock     = threading.RLock()
        self._ssh      = {}
        self._reqs     = {}
        self._tcp      = {}        # (numero, id) -> registro do túnel
        self._sem_servicos = {}
        self._sem_lock      = threading.Lock()
        self._host_efetivo  = {}   # sid -> host que funcionou
        self._dicas_peer    = {}   # numero -> dica de rede do cliente
        self.pares_path     = os.path.join(self.dir,
                                           'pares_conhecidos.json')
        self._pares         = self._ler_pares()  # chave_pub -> dica
        self._seg_sessoes   = {}   # (sid, cookie) -> Event (Cockpit)
        self._seg_lock      = threading.Lock()
        self._auth_lock     = threading.RLock()
        self.publicador     = None   # definido pelo rrfs_servidor
        self.rpc            = None
        from concurrent.futures import ThreadPoolExecutor
        self._rpc_pool      = ThreadPoolExecutor(
            max_workers=16, thread_name_prefix='Tox-RPC')
        self.config    = self._carregar()

    def set_firewall(self, fw):
        self._fw = fw

    def _tmp_dir(self):
        return os.path.join(self.dir, 'tmp')

    def _semaforo_servico(self, sid):
        with self._sem_lock:
            sem = self._sem_servicos.get(sid)
            if sem is None:
                sem = threading.Semaphore(
                    MAX_CONEXOES_SIMULTANEAS_POR_SERVICO
                )
                self._sem_servicos[sid] = sem
            return sem

    # ── config ────────────────────────────────────────────

    def _padrao(self):
        return {
            'ativo': True,
            'primeiro_acesso_feito': False,
            'clientes': [],      # [{chave, nome, desde, ultimo_acesso}]
            'pendentes': [],
            'servicos': [
                {'id': 'builtin-ssh', 'nome': 'SSH', 'tipo': 'ssh',
                 'esquema': 'http', 'interface': 'localhost',
                 'host': '127.0.0.1', 'porta': 22,
                 'comentario': 'Terminal SSH do servidor',
                 'ativo': True, 'builtin': True,
                 'porta_externa': False, 'porta_cliente': None},
            ]
        }

    def _carregar(self):
        try:
            if os.path.exists(self.cfg_path):
                with open(self.cfg_path, 'r', encoding='utf-8') as f:
                    cfg = json.load(f)
                # migração (v3.2): campos novos nos serviços antigos
                for s in cfg.get('servicos', []):
                    s.setdefault('porta_externa', False)
                    s.setdefault('porta_cliente', None)
                # migração v4.0: painel web não existe mais
                cfg['servicos'] = [x for x in cfg.get('servicos', [])
                                   if x.get('id') != 'builtin-admin']
                cfg.pop('aceitar_automatico', None)
                cfg.setdefault('clientes', [])
                cfg.setdefault('pendentes', [])
                cfg.setdefault('primeiro_acesso_feito',
                               bool(cfg['clientes']))
                cfg['ativo'] = True
                return cfg
        except Exception as e:
            logger.error(f"tox carregar: {e}")
        return self._padrao()

    def _salvar(self):
        try:
            tmp = self.cfg_path + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(self.config, f, indent=2, ensure_ascii=False)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.cfg_path)
        except Exception as e:
            logger.error(f"tox salvar: {e}")

    def _log(self, msg):
        eventos = self.__dict__.setdefault('_eventos', [])
        eventos.append(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}")
        del eventos[:-40]

    # ── dependências ──────────────────────────────────────

    def _lib_ok(self):
        try:
            carregar_libtoxcore()
            return True
        except Exception:
            return False

    def instalar_dependencias(self):
        try:
            executar_comando(
                'apt-get install -y libtoxcore-dev python3-paramiko',
                timeout=300
            )
            if self._lib_ok():
                return {'sucesso': True,
                        'mensagem': 'libtoxcore disponível.'}
            return {
                'sucesso': False,
                'erro': ('libtoxcore não encontrada após apt. '
                         'Compile o c-toxcore e rode '
                         '"ldconfig" (veja instruções).')
            }
        except Exception as e:
            logger.error(f"tox instalar_dependencias: {e}")
            return {'sucesso': False, 'erro': str(e)}

    # ── rede de saída ─────────────────────────────────────

    def _iface_saida(self):
        try:
            r = executar_comando(
                "ip route show default 2>/dev/null | "
                "awk '/default/ {print $5}' | head -1", timeout=10
            )
            if r['sucesso'] and r['saida'].strip():
                return r['saida'].strip()
        except Exception as e:
            logger.error(f"tox _iface_saida: {e}")
        return ''

    def _ip_interface(self, interface):
        if not interface or interface == 'localhost':
            return '127.0.0.1'
        if not RE_IFACE.match(interface):
            return '127.0.0.1'
        r = executar_comando(
            f"ip -4 addr show {interface} 2>/dev/null | "
            f"grep 'inet ' | awk '{{print $2}}' | "
            f"cut -d/ -f1 | head -1", timeout=10
        )
        return (r['saida'].strip() if r['sucesso'] else '') or '127.0.0.1'

    # ══════════════════════════════════════════════════════
    # STATUS
    # ══════════════════════════════════════════════════════

    def obter_status(self):
        try:
            rodando = self._no is not None
            rede = self._no.status_rede() if rodando else 0
            prob = []
            if self._fw:
                prob = self._fw.diagnosticar_regras_tox()
            return {
                'lib_ok':        self._lib_ok(),
                'paramiko_ok':   PARAMIKO_OK,
                'ativo':         self.config.get('ativo', False),
                'rodando':       rodando,
                'rede_status':   rede,
                'rede_texto':    {0: 'Offline', 1: 'Conectado (TCP)',
                                  2: 'Conectado (UDP)'}.get(rede, '?'),
                'endereco':      self._no.endereco_hex() if rodando
                                 else '',
                'clientes':      self.config.get('clientes', []),
                'amigos':        self._no.listar_amigos() if rodando
                                 else [],
                'pendentes':     self.config.get('pendentes', []),
                'servicos':      self.config.get('servicos', []),
                'total_servicos': len(self.config.get('servicos', [])),
                'nos_bootstrap': len(self._carregar_nos()),
                'interface_saida': self._iface_saida(),
                'fw_ok':         len(prob) == 0,
                'fw_problemas':  prob,
                'eventos':       list(self.__dict__.get('_eventos', [])),
                'transferencias_ativas': len(self._reqs),
                'tuneis_ativos': len(self._tcp),
                'relay_tcp_porta': (self._no.tcp_porta if rodando
                                    else 0),
                'ips_anunciados': (_ips_lan_anuncio() +
                                   _ips_globais_anuncio()),
            }
        except Exception as e:
            logger.error(f"tox obter_status: {e}")
            return {'lib_ok': False, 'ativo': False, 'rodando': False,
                    'servicos': [], 'amigos': [], 'pendentes': []}

    def obter_status_resumido(self):
        try:
            rodando = self._no is not None
            return {
                'ativo':    self.config.get('ativo', False),
                'rodando':  rodando,
                'rede_status': self._no.status_rede() if rodando else 0,
                'amigos':   len(self._no.listar_amigos()) if rodando
                            else 0,
                'servicos_ativos': len([
                    s for s in self.config.get('servicos', [])
                    if s.get('ativo')
                ]),
            }
        except Exception as e:
            logger.error(f"tox resumido: {e}")
            return {'ativo': False, 'rodando': False}

    # ══════════════════════════════════════════════════════
    # ATIVAR / DESATIVAR
    # ══════════════════════════════════════════════════════

    def _iniciar_no(self):
        with self._lock:
            if self._no is not None:
                return
            tcp = 0
            if self.config.get('relay_tcp_ativo', True):
                try:
                    tcp = int(self.config.get('relay_tcp_porta',
                                              PORTA_RELAY_TCP))
                except (TypeError, ValueError):
                    tcp = PORTA_RELAY_TCP
            self._l2_priv, self._l2_pub, self._l2_psk = \
                gerar_chaves_servidor(os.path.join(self.dir,
                                                   'l2_servidor.key'))
            self._l2 = CamadaL2('servidor', self._l2_priv, self._l2_psk,
                                autorizar=self._l2_autorizar)
            self._no = _NoTox(
                self.save_path, self._ao_pedido, self._ao_mensagem,
                self._ao_amigo, self._log, tcp_porta=tcp, l2=self._l2
            )
            self._migrar_amigos_existentes()
            self._gravar_id_arquivo()
            try:
                pub_tox = bytes.fromhex(self._no.endereco_hex())[:32]
                self._farol = FarolServidor(pub_tox,
                                            self._montar_dica_rede)
                self._farol.iniciar()
            except Exception as e:
                logger.error(f"tox farol: {e}")
            if self._no.tcp_porta:
                self._log(f"Servidor atuando como relay TCP "
                          f"(porta {self._no.tcp_porta}) e nó DHT")
            self._no.iniciar_loop()
        threading.Thread(target=self._bootstrap_inicial, daemon=True,
                         name='Tox-Bootstrap').start()
        threading.Thread(target=self._bootstrap_periodico, daemon=True,
                         name='Tox-BootstrapLoop').start()
        threading.Thread(target=self._loop_limpeza_tmp, daemon=True,
                         name='Tox-LimpezaTmp').start()
        threading.Thread(target=self._loop_rota, daemon=True,
                         name='Tox-Rota').start()
        threading.Thread(target=self._loop_docker_ifaces, daemon=True,
                         name='Tox-DockerIfaces').start()

    def _bootstrap_inicial(self):
        try:
            self._aplicar_pares_conhecidos()
            nos = self._carregar_nos()
            if not nos:
                self.atualizar_nos_online()
                nos = self._carregar_nos()
            if self._no and nos:
                # 1) rápido: rede sobe logo; 2) otimizado por latência
                ok = self._no.bootstrap(nos)
                self._log(f"Bootstrap enviado a {ok}/{len(nos)} nós")
                if self._no:
                    self._no.bootstrap_otimizado(nos)
        except Exception as e:
            logger.error(f"tox _bootstrap_inicial: {e}")

    def _bootstrap_periodico(self):
        while self._no is not None:
            for _ in range(1800):
                if self._no is None:
                    return
                time.sleep(1)
            try:
                if self._no and self._no.status_rede() == 0:
                    self._no.bootstrap_otimizado(self._carregar_nos())
            except Exception as e:
                logger.error(f"tox bootstrap periódico: {e}")

    def _loop_limpeza_tmp(self):
        while self._no is not None:
            try:
                agora = time.time()
                d = self._tmp_dir()
                for nome in os.listdir(d):
                    caminho = os.path.join(d, nome)
                    try:
                        if agora - os.path.getmtime(caminho) > 3600:
                            os.remove(caminho)
                    except OSError:
                        pass
            except Exception as e:
                logger.error(f"tox limpeza tmp: {e}")
            time.sleep(600)

    def ativar(self):
        try:
            if not self._lib_ok():
                return {
                    'sucesso': False,
                    'erro': ('libtoxcore não encontrada. Use '
                             '"Instalar dependências" ou compile o '
                             'c-toxcore.')
                }
            self._garantir_regras_ufw_tox()
            self._iniciar_no()
            self.config['ativo'] = True
            self._salvar()
            return {
                'sucesso': True,
                'mensagem': 'Tox ativado! Aguardando conexão à rede...',
                'endereco': self._no.endereco_hex()
            }
        except Exception as e:
            logger.error(f"tox ativar: {e}")
            self._no = None
            return {'sucesso': False, 'erro': str(e)}

    def restaurar(self):
        """v4.0: o Tox SEMPRE liga junto com o serviço (é o único canal
        de administração). O firewall já foi garantido antes."""
        try:
            if self._no is None:
                r = self.ativar()
                if not r.get('sucesso'):
                    logger.error(f"tox restaurar: {r.get('erro')}")
                return r
        except Exception as e:
            logger.error(f"tox restaurar: {e}")
        return {'sucesso': False}

    def _gravar_id_arquivo(self):
        try:
            caminho = os.path.join(self.dir, 'tox_id.txt')
            with open(caminho, 'w', encoding='utf-8') as f:
                f.write(self._no.endereco_hex() + '\n')
            os.chmod(caminho, 0o600)
            # ID RRFS = Tox (76) + chave pública L2 (64) + PSK (64)
            c2 = os.path.join(self.dir, 'rrfs_id.txt')
            with open(c2, 'w', encoding='utf-8') as f:
                f.write(montar_id_rrfs(self._no.endereco_hex(),
                                       self._l2_pub, self._l2_psk) + '\n')
            os.chmod(c2, 0o600)
        except Exception as e:
            logger.error(f"tox _gravar_id_arquivo: {e}")

    def desativar(self):
        try:
            with self._lock:
                no, self._no = self._no, None
            for chave in list(self._ssh):
                self._fechar_ssh(chave)
            for chave in list(self._reqs):
                self._limpar_req(chave)
            self._fechar_tuneis()
            if no:
                no.parar()
            farol = self.__dict__.pop('_farol', None)
            if farol:
                farol.parar()
            self._remover_regras_ufw_tox()
            self.config['ativo'] = False
            self._salvar()
            return {'sucesso': True, 'mensagem': 'Tox desativado'}
        except Exception as e:
            logger.error(f"tox desativar: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def reparar_firewall(self):
        try:
            if not self._fw:
                return {'sucesso': False,
                        'erro': 'Firewall não disponível'}
            self._garantir_regras_ufw_tox()
            return {
                'sucesso': True,
                'mensagem': 'Regras Tox recriadas!',
                'problemas': self._fw.diagnosticar_regras_tox(),
                'interface_saida': self._iface_saida(),
            }
        except Exception as e:
            logger.error(f"tox reparar_firewall: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def obter_diagnostico(self):
        try:
            s = self.obter_status()
            return {
                'sucesso': True,
                'lib_ok': s.get('lib_ok'),
                'rodando': s.get('rodando'),
                'rede_texto': s.get('rede_texto'),
                'nos_bootstrap': s.get('nos_bootstrap'),
                'interface_saida': s.get('interface_saida'),
                'fw_problemas': s.get('fw_problemas'),
                'eventos': s.get('eventos'),
                'transferencias_ativas': s.get('transferencias_ativas'),
                'tuneis_ativos': s.get('tuneis_ativos'),
                'dica': ('Sem internet: o Tox ainda funciona na LAN '
                         '(descoberta local) e reconecta usando os '
                         'nós salvos na identidade.')
            }
        except Exception as e:
            logger.error(f"tox diagnostico: {e}")
            return {'sucesso': False, 'erro': str(e)}

    # ══════════════════════════════════════════════════════
    # IDENTIDADE / AMIGOS
    # ══════════════════════════════════════════════════════

    def _exige_rodando(self):
        if self._no is None:
            return {'sucesso': False, 'erro': 'Tox não está ativo'}
        return None

    def renovar_nospam(self):
        e = self._exige_rodando()
        if e:
            return e
        novo = self._no.renovar_nospam()
        self._gravar_id_arquivo()        # atualiza o ID RRFS completo
        return {'sucesso': True, 'endereco': novo,
                'mensagem': 'Novo ID gerado (mesma chave, novo nospam).'}

    def id_rrfs(self):
        """ID RRFS completo (Tox + chave L2 + PSK). Só trafega pelo
        canal seguro de um cliente autorizado."""
        try:
            with open(os.path.join(self.dir, 'rrfs_id.txt'),
                      encoding='utf-8') as f:
                return {'sucesso': True, 'id': f.read().strip()}
        except OSError:
            return {'sucesso': False, 'erro': 'ID ainda não gerado'}

    def reiniciar_identidade(self):
        """Apaga a chave privada e gera identidade totalmente nova."""
        try:
            estava = self._no is not None
            if estava:
                self.desativar()
            if os.path.exists(self.save_path):
                os.remove(self.save_path)
            self.config['pendentes'] = []
            self._salvar()
            if estava:
                self.ativar()
            return {'sucesso': True,
                    'mensagem': 'Identidade recriada. Amigos removidos.',
                    'endereco': self._no.endereco_hex()
                    if self._no else ''}
        except Exception as e:
            logger.error(f"tox reiniciar_identidade: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def adicionar_amigo(self, endereco, mensagem='RRFS'):
        e = self._exige_rodando()
        if e:
            return e
        endereco = (endereco or '').strip()
        if not RE_ADDR.match(endereco):
            return {'sucesso': False,
                    'erro': 'ID Tox inválido (76 caracteres hex)'}
        num, cod = self._no.adicionar_por_endereco(
            bytes.fromhex(endereco), mensagem or 'RRFS'
        )
        if num is None:
            return {'sucesso': False,
                    'erro': f'Falha ao adicionar amigo (código {cod})'}
        return {'sucesso': True, 'mensagem': 'Pedido enviado.',
                'numero': num}

    def remover_amigo(self, numero):
        e = self._exige_rodando()
        if e:
            return e
        try:
            numero = int(numero)
        except (TypeError, ValueError):
            return {'sucesso': False, 'erro': 'Número inválido'}
        for chave in [k for k in self._ssh if k[0] == numero]:
            self._fechar_ssh(chave)
        for chave in [k for k in self._reqs if k[0] == numero]:
            self._limpar_req(chave)
        self._fechar_tuneis(numero=numero)
        self._no.remover_amigo(numero)
        return {'sucesso': True, 'mensagem': 'Amigo removido'}

    # ── autorização de clientes (v4.0) ────────────────────

    def _chave_autorizada(self, chave_hex):
        chave_hex = (chave_hex or '').upper()
        return any(c['chave'] == chave_hex
                   for c in self.config.get('clientes', []))

    def _numero_autorizado(self, numero):
        no = self._no
        if not no:
            return False
        info = no._amigos.get(numero)
        return bool(info) and self._chave_autorizada(
            info.get('chave_publica', ''))

    def _autorizar(self, chave_hex, nome=''):
        chave_hex = chave_hex.upper()
        if self._chave_autorizada(chave_hex):
            return
        self.config.setdefault('clientes', []).append({
            'chave': chave_hex,
            'nome': (nome or 'Cliente')[:60],
            'desde': datetime.now().isoformat(timespec='seconds'),
            'ultimo_acesso': '', 'l2': ''
        })
        self.config['primeiro_acesso_feito'] = True
        self.config['pendentes'] = [
            p for p in self.config.get('pendentes', [])
            if p['chave'] != chave_hex]
        self._salvar()
        self._avisar('clientes')

    def _pedir_handshake(self, numero):
        """Cliente (re)conectou: se ainda não há canal seguro, avisa em
        claro para ele refazer o handshake (cobre cliente que perdeu o
        evento de desconexão, p.ex. depois de o servidor reiniciar)."""
        try:
            for _ in range(3):
                time.sleep(2.0)
                no = self._no
                if (no is None or no.l2.pronto(numero)
                        or no._amigos.get(numero, {}).get('status', 0) == 0):
                    return
                no.enviar(numero, b'\x00' + json.dumps(
                    {'tipo': 'hs_pedir'}).encode())
        except Exception as e:
            logger.error(f"tox _pedir_handshake: {e}")

    def _l2_autorizar(self, numero, pub_cliente):
        """Camada 2: só cliente autorizado; a chave L2 dele é fixada no
        primeiro handshake e depois NÃO pode mudar."""
        no = self._no
        info = no._amigos.get(numero) if no else None
        if not info:
            return False
        chave = info.get('chave_publica', '').upper()
        pub = pub_cliente.hex().upper()
        with self._auth_lock:
            for c in self.config.get('clientes', []):
                if c['chave'] != chave:
                    continue
                if not c.get('l2'):
                    c['l2'] = pub
                    self._salvar()
                    self._log(f"Chave L2 fixada: {chave[:12]}...")
                    return True
                import hmac as _h
                if _h.compare_digest(c['l2'], pub):
                    c['ultimo_acesso'] = datetime.now().isoformat(
                        timespec='seconds')
                    return True
                logger.error(f"L2: chave divergente de {chave[:12]}...")
                self._log("ALERTA: chave L2 divergente (recusado)")
                return False
        return False

    def _avisar(self, topico):
        """Pede ao publicador de estado que empurre o tópico agora."""
        pub = getattr(self, 'publicador', None)
        if pub:
            try:
                pub.forcar(topico)
            except Exception as e:
                logger.error(f"tox _avisar {topico}: {e}")

    def _ao_pedido(self, chave_bytes, texto):
        chave_hex = chave_bytes.hex().upper()
        texto = ''.join(ch for ch in (texto or '') if ch.isprintable())
        with self._auth_lock:
            # 1) cliente já autorizado reconectando
            if self._chave_autorizada(chave_hex):
                self._no.aceitar_chave(chave_bytes)
                return
            # 2) PRIMEIRO acesso: aceita automaticamente (uma única vez)
            if (not self.config.get('primeiro_acesso_feito')
                    and not self.config.get('clientes')):
                self._autorizar(chave_hex, texto[:60] or 'Primeiro cliente')
                num, cod = self._no.aceitar_chave(chave_bytes)
                self._log(f"PRIMEIRO acesso aceito: {chave_hex[:16]}... "
                          f"cod={cod}")
                return
            # 3) demais: ficam pendentes até um admin aprovar
            pend = self.config.setdefault('pendentes', [])
            if not any(p['chave'] == chave_hex for p in pend):
                pend.append({'chave': chave_hex, 'mensagem': texto[:120],
                             'data': datetime.now().isoformat(
                                 timespec='seconds')})
                del pend[:-20]
                self._salvar()
                self._avisar('clientes')
            self._log(f"Pedido pendente: {chave_hex[:16]}...")

    def aprovar_pedido(self, chave_hex):
        e = self._exige_rodando()
        if e:
            return e
        chave_hex = (chave_hex or '').upper()
        if not RE_HEX64.match(chave_hex):
            return {'sucesso': False, 'erro': 'Chave inválida'}
        pend = next((p for p in self.config.get('pendentes', [])
                     if p['chave'] == chave_hex), None)
        if not pend:
            return {'sucesso': False, 'erro': 'Pedido não encontrado'}
        with self._auth_lock:
            self._autorizar(chave_hex, pend.get('mensagem', ''))
            num, cod = self._no.aceitar_chave(bytes.fromhex(chave_hex))
        if num is None:
            return {'sucesso': False,
                    'erro': f'Falha ao aceitar (código {cod})'}
        return {'sucesso': True, 'mensagem': 'Cliente autorizado'}

    def rejeitar_pedido(self, chave_hex):
        chave_hex = (chave_hex or '').upper()
        self.config['pendentes'] = [
            p for p in self.config.get('pendentes', [])
            if p['chave'] != chave_hex
        ]
        self._salvar()
        self._avisar('clientes')
        return {'sucesso': True, 'mensagem': 'Pedido recusado'}

    def revogar_cliente(self, chave_hex):
        e = self._exige_rodando()
        if e:
            return e
        chave_hex = (chave_hex or '').upper()
        cl = self.config.get('clientes', [])
        if not any(c['chave'] == chave_hex for c in cl):
            return {'sucesso': False, 'erro': 'Cliente não encontrado'}
        if len(cl) <= 1:
            return {'sucesso': False,
                    'erro': 'Não é possível remover o único cliente '
                            'autorizado (você perderia o acesso).'}
        self.config['clientes'] = [c for c in cl if c['chave'] != chave_hex]
        self._salvar()
        for n, i in list(self._no._amigos.items()):
            if i.get('chave_publica', '').upper() == chave_hex:
                self.remover_amigo(n)
        self._avisar('clientes')
        return {'sucesso': True, 'mensagem': 'Acesso revogado'}

    def renomear_cliente(self, chave_hex, nome):
        for c in self.config.get('clientes', []):
            if c['chave'] == (chave_hex or '').upper():
                c['nome'] = str(nome or '')[:60] or c['nome']
                self._salvar()
                self._avisar('clientes')
                return {'sucesso': True}
        return {'sucesso': False, 'erro': 'Cliente não encontrado'}

    def listar_clientes(self):
        """Estado do tópico 'clientes' (sem dados voláteis)."""
        conectados = {}
        if self._no:
            for a in self._no.listar_amigos():
                conectados[a['chave_publica'].upper()] = a['conectado']
        return {
            'primeiro_acesso_feito': bool(
                self.config.get('primeiro_acesso_feito')),
            'autorizados': [
                {'chave': c['chave'], 'nome': c.get('nome', ''),
                 'desde': c.get('desde', ''),
                 'l2_fixada': bool(c.get('l2')),
                 'online': bool(conectados.get(c['chave'], False))}
                for c in self.config.get('clientes', [])],
            'pendentes': list(self.config.get('pendentes', [])),
        }

    def _migrar_amigos_existentes(self):
        """Upgrade de versões antigas: amigos já pareados continuam
        autorizados (só na primeira vez)."""
        if self.config.get('clientes') or not self._no:
            return
        if self.config.get('primeiro_acesso_feito'):
            return
        amigos = self._no.listar_amigos()
        for a in amigos:
            if a.get('chave_publica'):
                self._autorizar(a['chave_publica'], 'Cliente (migrado)')
        if amigos:
            self._log(f"{len(amigos)} amigo(s) antigo(s) autorizado(s)")

    # ══════════════════════════════════════════════════════
    # ROTA MAIS PRÓXIMA (dica de rede LAN)
    # ══════════════════════════════════════════════════════

    def _ler_pares(self):
        try:
            if os.path.exists(self.pares_path):
                with open(self.pares_path, 'r', encoding='utf-8') as f:
                    d = json.load(f)
                if isinstance(d, dict):
                    return d
        except Exception as e:
            logger.error(f"tox ler pares: {e}")
        return {}

    def _salvar_pares(self):
        try:
            tmp = self.pares_path + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(self._pares, f, indent=2, ensure_ascii=False)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.pares_path)
        except Exception as e:
            logger.error(f"tox salvar pares: {e}")

    def _aplicar_pares_conhecidos(self):
        """Na partida: reaplica os últimos IPs conhecidos dos clientes
        (não depende dos nós públicos estarem no ar)."""
        no = self._no
        if not no:
            return
        for numero, info in list(no._amigos.items()):
            d = self._pares.get(info.get('chave_publica', ''))
            if not d:
                continue
            self._dicas_peer[numero] = d
            n = no.aplicar_dica_lan(d.get('ips', []), d.get('porta', 0),
                                    d.get('dht_id', ''),
                                    d.get('ips_globais', []),
                                    d.get('tcp_porta', 0))
            self._log(f"Último endereço conhecido do cliente #{numero} "
                      f"reaplicado ({n})")

    def _montar_dica_rede(self):
        no = self._no
        if not no:
            return None
        dht, porta = no.dht_id_hex(), no.porta_udp()
        ips, globais = _ips_lan_anuncio(), _ips_globais_anuncio()
        if not (dht and porta and (ips or globais)):
            return None
        return {'tipo': 'dica_rede', 'dht_id': dht, 'porta': porta,
                'ips': ips, 'ips_globais': globais,
                'tcp_porta': no.tcp_porta}

    def _enviar_dica_rede(self, numero):
        try:
            for _ in range(40):          # espera o canal seguro (camada 2)
                if self._no is None or self._no.l2.pronto(numero):
                    break
                time.sleep(0.5)
            d = self._montar_dica_rede()
            if d:
                self._enviar(numero, d)
        except Exception as e:
            logger.error(f"tox enviar dica_rede: {e}")

    def _receber_dica_rede(self, numero, msg):
        try:
            ips = [i for i in (msg.get('ips') or [])[:6]
                   if _ip_lan_valido(i)]
            globais = [i for i in (msg.get('ips_globais') or [])[:6]
                       if _ip_global_valido(i)]
            dht = str(msg.get('dht_id', ''))
            porta = int(msg.get('porta', 0))
            tcp = int(msg.get('tcp_porta', 0) or 0)
            if not tcp or not 1024 <= tcp <= 65535:
                tcp = 0
            if not (ips or globais) or not RE_HEX64.match(dht) or \
                    not 1024 <= porta <= 65535:
                return
            d = {'ips': ips, 'ips_globais': globais, 'dht_id': dht,
                 'porta': porta, 'tcp_porta': tcp}
            self._dicas_peer[numero] = d
            chave = (self._no._amigos.get(numero, {})
                     .get('chave_publica', '')) if self._no else ''
            if chave:
                self._pares[chave] = dict(d, ts=int(time.time()))
                self._salvar_pares()
            n = self._no.aplicar_dica_lan(ips, porta, dht, globais,
                                          tcp) if self._no else 0
            self._log(f"Dica de rede do cliente #{numero}: "
                      f"{', '.join(ips + globais)}:{porta} (bootstrap {n})")
        except Exception as e:
            logger.error(f"tox receber dica_rede: {e}")

    def _loop_rota(self):
        """Enquanto algum amigo estiver só via relay TCP, reenvia a
        dica e re-aplica a dica do par: força o upgrade para UDP
        direto assim que a LAN responde."""
        while self._no is not None:
            for _ in range(DICA_REDE_INTERVALO):
                if self._no is None:
                    return
                time.sleep(1)
            try:
                no = self._no
                if not no:
                    return
                for numero, info in list(no._amigos.items()):
                    if info.get('status', 0) != 1:
                        continue
                    self._enviar_dica_rede(numero)
                    d = self._dicas_peer.get(numero)
                    if d:
                        no.aplicar_dica_lan(
                            d.get('ips', []), d['porta'], d['dht_id'],
                            d.get('ips_globais', []),
                            d.get('tcp_porta', 0))
            except Exception as e:
                logger.error(f"tox _loop_rota: {e}")

    def _ao_amigo(self, numero, status):
        self._avisar('clientes')
        if status == 0 and self._no and self._no.l2:
            self._no.l2.esquecer(numero)
        elif status != 0 and self._no:
            threading.Thread(target=self._pedir_handshake, args=(numero,),
                             daemon=True, name='Tox-HS').start()
        if status != 0:
            threading.Thread(target=self._enviar_dica_rede,
                             args=(numero,), daemon=True,
                             name='Tox-Dica').start()
        if status == 0:
            for chave in [k for k in self._ssh if k[0] == numero]:
                self._fechar_ssh(chave)
            for chave in [k for k in self._reqs if k[0] == numero]:
                self._limpar_req(chave)
            self._fechar_tuneis(numero=numero)

    # ══════════════════════════════════════════════════════
    # BOOTSTRAP
    # ══════════════════════════════════════════════════════

    def _carregar_nos(self):
        try:
            if os.path.exists(self.nos_path):
                with open(self.nos_path, 'r', encoding='utf-8') as f:
                    return [n for n in json.load(f)
                            if RE_HEX64.match(n.get('chave_publica', ''))]
        except Exception as e:
            logger.error(f"tox carregar_nos: {e}")
        return []

    def _salvar_nos(self, nos):
        try:
            with open(self.nos_path, 'w', encoding='utf-8') as f:
                json.dump(nos, f, indent=2, ensure_ascii=False)
        except Exception as e:
            logger.error(f"tox salvar_nos: {e}")

    def listar_nos(self):
        return {'sucesso': True, 'nos': self._carregar_nos()}

    def atualizar_nos_online(self):
        """Busca nós públicos (precisa de internet)."""
        try:
            req = urllib.request.Request(
                'https://nodes.tox.chat/json',
                headers={'User-Agent': 'RRFS-Tox'}
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                dados = json.loads(r.read().decode('utf-8'))
            atuais = self._carregar_nos()
            existentes = {(n['ip'], int(n['porta'])) for n in atuais}
            novos = 0
            for it in dados.get('nodes', []):
                ip = it.get('ipv4')
                chave = (it.get('public_key') or '').upper()
                if (not it.get('status_udp') or not ip or ip == '-'
                        or not RE_HEX64.match(chave)):
                    continue
                porta = int(it.get('port', 33445))
                if (ip, porta) in existentes:
                    continue
                atuais.append({
                    'ip': ip, 'porta': porta, 'chave_publica': chave,
                    'tcp_ports': it.get('tcp_ports') or [],
                    'origem': 'nodes.tox.chat'
                })
                existentes.add((ip, porta))
                novos += 1
            self._salvar_nos(atuais)
            if self._no and atuais:
                self._no.bootstrap(atuais)
            return {'sucesso': True, 'novos': novos,
                    'total': len(atuais),
                    'mensagem': f'{novos} nós novos adicionados'}
        except Exception as e:
            logger.error(f"tox atualizar_nos: {e}")
            return {'sucesso': False,
                    'erro': f'Sem acesso à lista online: {e}'}

    def adicionar_no(self, ip, porta, chave_publica):
        try:
            ip = (ip or '').strip()
            ipaddress.ip_address(ip)
            porta = int(porta)
            chave = (chave_publica or '').strip().upper()
            if not RE_HEX64.match(chave):
                return {'sucesso': False,
                        'erro': 'Chave pública deve ter 64 hex'}
            if not (1 <= porta <= 65535):
                return {'sucesso': False, 'erro': 'Porta inválida'}
            nos = self._carregar_nos()
            nos.append({'ip': ip, 'porta': porta, 'chave_publica': chave,
                        'tcp_ports': [], 'origem': 'manual'})
            self._salvar_nos(nos)
            if self._no:
                self._no.bootstrap([nos[-1]])
            return {'sucesso': True, 'mensagem': 'Nó adicionado'}
        except ValueError:
            return {'sucesso': False, 'erro': 'IP ou porta inválidos'}
        except Exception as e:
            logger.error(f"tox adicionar_no: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def remover_no(self, indice):
        try:
            nos = self._carregar_nos()
            indice = int(indice)
            if 0 <= indice < len(nos):
                nos.pop(indice)
                self._salvar_nos(nos)
            return {'sucesso': True, 'mensagem': 'Nó removido'}
        except Exception as e:
            logger.error(f"tox remover_no: {e}")
            return {'sucesso': False, 'erro': str(e)}

    # ══════════════════════════════════════════════════════
    # SERVIÇOS
    # ══════════════════════════════════════════════════════

    def _validar_servico(self, nome, porta, interface, ip_custom):
        nome = (nome or '').strip()
        if not RE_NOME.match(nome):
            return None, ('Nome inválido: use de 1 a 60 caracteres, sem '
                          '< > " \' ` \\ / | ; & $')
        try:
            porta = int(porta)
        except (TypeError, ValueError):
            return None, 'Porta inválida'
        if not (1 <= porta <= 65535):
            return None, 'Porta: 1-65535'
        interface = (interface or 'localhost').strip()
        if interface != 'localhost' and not RE_IFACE.match(interface):
            return None, 'Interface inválida'
        ip_custom = (ip_custom or '').strip()
        if ip_custom:
            try:
                ipaddress.ip_address(ip_custom)
            except ValueError:
                return None, 'IP de destino inválido'
            host = ip_custom
        else:
            host = self._ip_interface(interface)
        return {'nome': nome, 'porta': porta,
                'interface': interface, 'host': host}, None

    def _resolver_porta_externa(self, tipo, porta_destino, ativo,
                                porta_cliente, sid):
        """Valida 'porta externa'. Retorna (ativo, porta_cliente, erro).
        Serviço do tipo 'tcp' sempre tem porta externa (é o único
        modo de acessá-lo)."""
        ativo = bool(ativo) or tipo == 'tcp'
        if not ativo:
            return False, None, None
        if porta_cliente in (None, '', 0, '0'):
            porta_cliente = porta_destino
        try:
            pc = int(porta_cliente)
        except (TypeError, ValueError):
            return None, None, 'Porta local do cliente inválida'
        if not (1 <= pc <= 65535):
            return None, None, 'Porta local do cliente: 1-65535'
        if pc == PORTA_RESERVADA_CLIENTE:
            return None, None, (f'A porta {PORTA_RESERVADA_CLIENTE} é '
                                f'usada pelo painel do cliente. '
                                f'Escolha outra.')
        for o in self.config.get('servicos', []):
            if (o.get('id') != sid and o.get('porta_externa') and
                    o.get('porta_cliente') == pc):
                return None, None, (f'A porta local {pc} já é usada pelo '
                                    f'serviço "{o.get("nome")}". '
                                    f'Informe outra porta local.')
        return True, pc, None

    def listar_servicos(self):
        return {'sucesso': True,
                'servicos': self.config.get('servicos', [])}

    def adicionar_servico(self, nome, porta, interface='localhost',
                          ip_destino_custom='', tipo='http',
                          esquema='http', comentario='',
                          porta_externa=False, porta_cliente=None):
        try:
            v, err = self._validar_servico(nome, porta, interface,
                                           ip_destino_custom)
            if err:
                return {'sucesso': False, 'erro': err}
            if tipo not in TIPOS_SERVICO:
                return {'sucesso': False, 'erro': 'Tipo inválido'}
            if esquema not in ('http', 'https'):
                esquema = 'http'
            if any(s['nome'] == v['nome']
                   for s in self.config['servicos']):
                return {'sucesso': False,
                        'erro': f'"{v["nome"]}" já existe'}
            pe, pc, err = self._resolver_porta_externa(
                tipo, v['porta'], porta_externa, porta_cliente, None
            )
            if err:
                return {'sucesso': False, 'erro': err}
            srv = {
                'id': uuid.uuid4().hex[:8], 'nome': v['nome'],
                'tipo': tipo, 'esquema': esquema,
                'interface': v['interface'], 'host': v['host'],
                'porta': v['porta'],
                'comentario': str(comentario or '')[:200],
                'ativo': False, 'builtin': False,
                'porta_externa': pe, 'porta_cliente': pc,
            }
            self.config['servicos'].append(srv)
            self._salvar()
            return {'sucesso': True, 'servico': srv,
                    'mensagem': f'"{v["nome"]}" adicionado '
                                f'({v["host"]}:{v["porta"]}). '
                                f'Ative para publicar.'}
        except Exception as e:
            logger.error(f"tox adicionar_servico: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def editar_servico(self, sid, nome, porta, interface='localhost',
                       ip_destino_custom='', esquema=None,
                       comentario=None, porta_externa=None,
                       porta_cliente=None):
        try:
            for s in self.config['servicos']:
                if s['id'] != sid:
                    continue

                # porta externa: None = não mexer
                if porta_externa is None:
                    pe_pedido = s.get('porta_externa', False)
                    pc_pedido = s.get('porta_cliente')
                else:
                    pe_pedido = bool(porta_externa)
                    pc_pedido = porta_cliente

                if s.get('builtin'):
                    pe, pc, err = self._resolver_porta_externa(
                        s['tipo'], s['porta'], pe_pedido, pc_pedido,
                        sid
                    )
                    if err:
                        return {'sucesso': False, 'erro': err}
                    if comentario is not None:
                        s['comentario'] = str(comentario)[:200]
                    s['porta_externa'], s['porta_cliente'] = pe, pc
                    self._salvar()
                    self._fechar_tuneis(sid=sid)
                    return {'sucesso': True,
                            'mensagem': 'Serviço atualizado'}

                v, err = self._validar_servico(nome, porta, interface,
                                               ip_destino_custom)
                if err:
                    return {'sucesso': False, 'erro': err}
                if any(o['nome'] == v['nome'] and o['id'] != sid
                       for o in self.config['servicos']):
                    return {'sucesso': False,
                            'erro': f'"{v["nome"]}" já existe'}
                pe, pc, err = self._resolver_porta_externa(
                    s['tipo'], v['porta'], pe_pedido, pc_pedido, sid
                )
                if err:
                    return {'sucesso': False, 'erro': err}
                s.update({'nome': v['nome'], 'porta': v['porta'],
                          'interface': v['interface'],
                          'host': v['host'],
                          'porta_externa': pe, 'porta_cliente': pc})
                if esquema in ('http', 'https'):
                    s['esquema'] = esquema
                if comentario is not None:
                    s['comentario'] = str(comentario)[:200]
                self._host_efetivo.pop(sid, None)
                self._salvar()
                self._fechar_tuneis(sid=sid)
                self._sincronizar_regras_servicos()
                return {'sucesso': True,
                        'mensagem': f'"{v["nome"]}" editado'}
            return {'sucesso': False, 'erro': 'Não encontrado'}
        except Exception as e:
            logger.error(f"tox editar_servico: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def remover_servico(self, sid):
        try:
            for i, s in enumerate(self.config['servicos']):
                if s['id'] == sid:
                    if s.get('builtin'):
                        return {'sucesso': False,
                                'erro': 'Serviço padrão não pode '
                                        'ser removido'}
                    self.config['servicos'].pop(i)
                    self._host_efetivo.pop(sid, None)
                    self._salvar()
                    self._fechar_tuneis(sid=sid)
                    self._sincronizar_regras_servicos()
                    return {'sucesso': True,
                            'mensagem': f'"{s["nome"]}" removido'}
            return {'sucesso': False, 'erro': 'Não encontrado'}
        except Exception as e:
            logger.error(f"tox remover_servico: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def alternar_servico(self, sid):
        try:
            for s in self.config['servicos']:
                if s['id'] == sid:
                    s['ativo'] = not s.get('ativo', False)
                    self._salvar()
                    if not s['ativo']:
                        self._fechar_tuneis(sid=sid)
                    self._sincronizar_regras_servicos()
                    return {'sucesso': True, 'ativo': s['ativo'],
                            'mensagem': f'"{s["nome"]}" '
                                        + ('ativado' if s['ativo']
                                           else 'desativado')}
            return {'sucesso': False, 'erro': 'Não encontrado'}
        except Exception as e:
            logger.error(f"tox alternar_servico: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def importar_servicos(self, servicos):
        ok = err = 0
        for s in servicos or []:
            if s.get('builtin'):
                continue
            r = self.adicionar_servico(
                s.get('nome', ''), s.get('porta', 80),
                s.get('interface', 'localhost'),
                s.get('host', '') if s.get('interface') != 'localhost'
                else '',
                s.get('tipo', 'http'), s.get('esquema', 'http'),
                s.get('comentario', ''),
                s.get('porta_externa', False),
                s.get('porta_cliente')
            )
            if r.get('sucesso'):
                ok += 1
            else:
                err += 1
        return {'sucesso': True,
                'mensagem': f'{ok} serviços importados, {err} erros'}

    def _servico_ativo(self, sid, tipo):
        for s in self.config.get('servicos', []):
            if s['id'] == sid and s.get('ativo') and s['tipo'] == tipo:
                return s
        return None

    def _hosts_candidatos(self, srv):
        """Host cadastrado primeiro; se o serviço é DESTA máquina,
        também 127.0.0.1 e os IPs locais (o app pode escutar só em um
        deles). Host remoto da LAN: só ele mesmo."""
        host = srv['host']
        locais = _ips_locais()
        if host in locais or host.startswith('127.'):
            cands = ([self._host_efetivo.get(srv['id'], host), host,
                      '127.0.0.1'] + sorted(locais))
        else:
            cands = [host]
        vistos, saida = set(), []
        for c in cands:
            if c and c not in vistos:
                vistos.add(c)
                saida.append(c)
        return saida

    def _testar_http(self, srv, host):
        conn = None
        try:
            conn = self._nova_conexao(srv, host)
            conn.timeout = 10
            conn.request('GET', '/', headers={'Accept': '*/*'})
            resp = conn.getresponse()
            status = resp.status
            resp.read1(512)
            return True, f'HTTP {status}'
        except Exception as e:
            return False, str(e) or e.__class__.__name__
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

    def testar_servico(self, sid):
        """Diagnóstico: TCP em cada host candidato + um GET / real no
        primeiro que aceitar conexão."""
        try:
            srv = next((s for s in self.config.get('servicos', [])
                        if s['id'] == sid), None)
            if not srv:
                return {'sucesso': False, 'erro': 'Não encontrado'}
            resultados = []
            http_testado = False
            for h in self._hosts_candidatos(srv):
                t0 = time.time()
                try:
                    with socket.create_connection(
                            (h, int(srv['porta'])), timeout=3):
                        ok, err = True, ''
                except OSError as e:
                    ok, err = False, str(e)
                item = {'host': h, 'porta': srv['porta'], 'ok': ok,
                        'erro': err,
                        'ms': int((time.time() - t0) * 1000)}
                if ok and not http_testado and srv.get('tipo') == 'http':
                    http_testado = True
                    t1 = time.time()
                    ok_h, txt = self._testar_http(srv, h)
                    item['http'] = txt
                    item['http_ok'] = ok_h
                    item['http_ms'] = int((time.time() - t1) * 1000)
                resultados.append(item)

            tcp_ok = any(r['ok'] for r in resultados)
            http_ok = any(r.get('http_ok') for r in resultados)
            regras = []
            if self._fw:
                regras = [r.get('nome') for r in self._fw.regras
                          if str(r.get('nome', '')).startswith(
                              'Tox:docker:')]
            if http_ok:
                dica = 'Serviço respondendo normalmente.'
            elif tcp_ok and srv.get('tipo') == 'http':
                dica = ('A porta aceita conexão mas o serviço não '
                        'respondeu ao HTTP. Se for container Docker, '
                        'o UFW pode estar barrando a saída para a rede '
                        'do Docker (regras Tox:docker:* criadas: '
                        f'{len(regras)}). Confira também http x https.')
            elif tcp_ok:
                dica = 'Porta aberta (conexão TCP aceita).'
            else:
                dica = ('Nada escutando/respondendo nessa porta. Para '
                        'serviço deste servidor use "Detectar portas"; '
                        'para dispositivo da LAN (ex.: MikroTik) confira '
                        'IP, porta e se o serviço está habilitado no '
                        'equipamento (ex.: IP > Services > winbox).')
            return {
                'sucesso': True, 'servico': srv['nome'],
                'resultados': resultados, 'dica': dica,
                'ifaces_docker': self._interfaces_docker(),
                'regras_docker': regras,
            }
        except Exception as e:
            logger.error(f"tox testar_servico: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def descobrir_portas(self):
        """Lista portas TCP em escuta (ss) e containers publicados
        (docker ps) para o administrador escolher a porta certa."""
        try:
            r = executar_comando("ss -ltnpH 2>/dev/null", timeout=8)
            docker = {}
            rd = executar_comando(
                "docker ps --format '{{.Names}}|{{.Ports}}' 2>/dev/null",
                timeout=8)
            if rd['sucesso']:
                for linha in rd['saida'].splitlines():
                    nome, _, portas = linha.partition('|')
                    for m in re.finditer(r'(\d+)->(\d+)/tcp', portas):
                        docker.setdefault(int(m.group(1)), nome)
            itens = {}
            if r['sucesso']:
                for linha in r['saida'].splitlines():
                    p = linha.split()
                    if len(p) < 4:
                        continue
                    bind, _, porta = p[3].rpartition(':')
                    if not porta.isdigit():
                        continue
                    porta = int(porta)
                    bind = bind.strip('[]') or '*'
                    proc = ''
                    m = re.search(r'users:\(\("([^"]+)"', linha)
                    if m:
                        proc = m.group(1)
                    if porta in docker:
                        proc = f'docker: {docker[porta]}'
                    if porta in itens:
                        itens[porta]['binds'].add(bind)
                    else:
                        itens[porta] = {'porta': porta, 'binds': {bind},
                                        'processo': proc}
            lista = []
            for porta in sorted(itens):
                it = itens[porta]
                lista.append({
                    'porta': porta,
                    'bind': ', '.join(sorted(it['binds'])),
                    'processo': it['processo'],
                    'so_local': all(b.startswith('127.') or b == '::1'
                                    for b in it['binds']),
                })
            return {'sucesso': True, 'portas': lista}
        except Exception as e:
            logger.error(f"tox descobrir_portas: {e}")
            return {'sucesso': False, 'erro': str(e)}

    # ══════════════════════════════════════════════════════
    # UFW
    # ══════════════════════════════════════════════════════

    def _garantir_regras_ufw_tox(self):
        fw = self._fw
        if not fw:
            logger.error("tox: firewall não definido")
            return False
        try:
            from modulos.firewall_ufw import FirewallUFW
            cat   = FirewallUFW.CAT_TOX
            iface = ''   # qualquer interface (cabo/Wi-Fi podem trocar)
            fw.remover_regras_prefixo(cat, 'Tox:infra:')

            def regra(nome, direcao, proto, porta, interface=iface):
                fw.adicionar_regra_automatica(nome, {
                    'nome': nome, 'interface': interface,
                    'direcao': direcao, 'protocolo': proto,
                    'ip': '', 'porta': porta
                }, cat)

            regra('Tox:infra:saida:udp', 'out', 'udp', '')
            for p in ('53', '80', '443', '3389', '33445'):
                regra(f'Tox:infra:saida:tcp:{p}', 'out', 'tcp', p)
            regra('Tox:infra:entrada:udp', 'in', 'udp',
                  f'{PORTA_UDP_INICIO}:{PORTA_UDP_FIM}', interface='')
            regra('Tox:infra:entrada:udp:farol', 'in', 'udp',
                  str(PORTA_FAROL), interface='')
            if self.config.get('relay_tcp_ativo', True):
                regra('Tox:infra:entrada:tcp:relay', 'in', 'tcp',
                      str(self.config.get('relay_tcp_porta',
                                          PORTA_RELAY_TCP)), interface='')

            self._sincronizar_regras_servicos()
            return True
        except Exception as e:
            logger.error(f"tox _garantir_regras_ufw: {e}")
            return False

    def _sincronizar_regras_servicos(self):
        """Regras de destino só existem para serviços ATIVOS."""
        fw = self._fw
        if not fw:
            return
        try:
            from modulos.firewall_ufw import FirewallUFW
            cat = FirewallUFW.CAT_TOX
            fw.remover_regras_prefixo(cat, 'Tox:srv:')
            if not self.config.get('ativo') and self._no is None:
                fw.remover_regras_prefixo(cat, 'Tox:docker:')
                return
            self._sincronizar_regras_docker()
            for s in self.config.get('servicos', []):
                if not s.get('ativo'):
                    continue
                host, porta = s['host'], str(s['porta'])
                nome = f"Tox:srv:{s['nome']}"
                if host.startswith('127.'):
                    fw.adicionar_regra_automatica(nome, {
                        'nome': nome, 'interface': 'lo',
                        'direcao': 'in', 'protocolo': 'tcp',
                        'ip': '127.0.0.0/8', 'porta': porta
                    }, cat)
                else:
                    # saída em QUALQUER interface (IP de container
                    # Docker vai por docker0/br-*, não pela interface da
                    # LAN). Também vale para equipamentos da LAN
                    # (MikroTik/Winbox). Respostas voltam por conntrack.
                    iface = (s['interface']
                             if s['interface'] not in ('', 'localhost')
                             else '')
                    fw.adicionar_regra_automatica(nome, {
                        'nome': nome, 'interface': iface,
                        'direcao': 'out', 'protocolo': 'tcp',
                        'ip': host, 'porta': porta
                    }, cat)
        except Exception as e:
            logger.error(f"tox _sincronizar_regras: {e}")

    def _interfaces_docker(self):
        """Bridges do Docker/libvirt (docker0, br-*, virbr*)."""
        nomes = []
        try:
            r = executar_comando("ip -o link show 2>/dev/null", timeout=5)
            if r['sucesso']:
                for linha in r['saida'].splitlines():
                    m = re.match(r'\d+:\s+([^:@\s]+)', linha)
                    if not m:
                        continue
                    n = m.group(1)
                    if (n.startswith(('docker', 'br-', 'virbr')) and
                            RE_IFACE.match(n)):
                        nomes.append(n)
        except Exception as e:
            logger.error(f"tox _interfaces_docker: {e}")
        return sorted(set(nomes))

    def _sincronizar_regras_docker(self):
        """Permite SAÍDA TCP do host nas bridges do Docker. Sem isso,
        com 'default deny outgoing', o docker-proxy (portas publicadas
        acessadas via 127.0.0.1) não consegue falar com o container e
        a requisição fica pendurada até dar timeout. Só vale para
        tráfego host -> containers (não libera internet)."""
        fw = self._fw
        if not fw:
            return
        try:
            from modulos.firewall_ufw import FirewallUFW
            cat = FirewallUFW.CAT_TOX
            fw.remover_regras_prefixo(cat, 'Tox:docker:')
            if not any(s.get('ativo')
                       for s in self.config.get('servicos', [])):
                return
            for iface in self._interfaces_docker():
                nome = f'Tox:docker:{iface}'
                fw.adicionar_regra_automatica(nome, {
                    'nome': nome, 'interface': iface,
                    'direcao': 'out', 'protocolo': 'tcp',
                    'ip': '', 'porta': ''
                }, cat)
        except Exception as e:
            logger.error(f"tox _sincronizar_regras_docker: {e}")

    def _loop_docker_ifaces(self):
        """Redes Docker novas (compose/CasaOS) viram regra sozinhas."""
        ult = tuple(self._interfaces_docker())
        while self._no is not None:
            for _ in range(30):
                if self._no is None:
                    return
                time.sleep(1)
            try:
                atual = tuple(self._interfaces_docker())
                if atual != ult:
                    ult = atual
                    self._sincronizar_regras_docker()
            except Exception as e:
                logger.error(f"tox _loop_docker_ifaces: {e}")

    def _remover_regras_ufw_tox(self):
        fw = self._fw
        if not fw:
            return
        try:
            from modulos.firewall_ufw import FirewallUFW
            fw.remover_regras_prefixo(FirewallUFW.CAT_TOX, 'Tox:')
        except Exception as e:
            logger.error(f"tox _remover_regras_ufw: {e}")

    # ══════════════════════════════════════════════════════
    # DESPACHO DE MENSAGENS DOS CLIENTES
    # ══════════════════════════════════════════════════════

    def _ao_mensagem(self, numero, msg):
        tipo = msg.get('tipo') if isinstance(msg, dict) else None
        # v4.0: só clientes AUTORIZADOS falam com o servidor
        if not self._numero_autorizado(numero):
            return
        try:
            if tipo == 'rpc':
                self._rpc_pool.submit(self._tratar_rpc, numero, msg)
            elif tipo == 'sync':
                self._tratar_sync(numero, msg)
            elif tipo == 'listar_servicos':
                lista = [{'id': s['id'], 'nome': s['nome'],
                          'tipo': s['tipo'],
                          'comentario': s.get('comentario', ''),
                          'porta_externa': bool(s.get('porta_externa')),
                          'porta_cliente': s.get('porta_cliente')}
                         for s in self.config.get('servicos', [])
                         if s.get('ativo')]
                self._enviar(numero, {'tipo': 'lista_servicos',
                                      'dados': lista})
            elif tipo == 'dica_rede':
                self._receber_dica_rede(numero, msg)
            elif tipo == 'dica_rede_pedir':
                self._enviar_dica_rede(numero)
            elif tipo == 'http_abrir':
                self._http_abrir(numero, msg)
            elif tipo == 'http_corpo':
                self._http_corpo(numero, msg)
            elif tipo == 'http_corpo_fim':
                self._http_corpo_fim(numero, msg)
            elif tipo == 'http_cancelar':
                self._http_cancelar(numero, msg)
            elif tipo == 'tcp_abrir':
                self._tcp_abrir(numero, msg)
            elif tipo == 'tcp_dados':
                reg = self._tcp.get((numero, msg.get('id')))
                if reg:
                    reg['fila'].put(base64.b64decode(msg.get('dados', '')))
                else:
                    log_tunel.info("tcp_dados recebido para túnel "
                                   "inexistente/encerrado (descartado)")
            elif tipo == 'tcp_fechar':
                self._fechar_tcp((numero, msg.get('id')))
            elif tipo == 'ssh_abrir':
                self._ssh_abrir(numero, msg)
            elif tipo == 'ssh_dados':
                par = self._ssh.get((numero, msg.get('session_id')))
                if par:
                    par[1].send(base64.b64decode(msg.get('dados', '')))
            elif tipo == 'ssh_fechar':
                self._fechar_ssh((numero, msg.get('session_id')))
        except Exception as e:
            logger.error(f"tox mensagem '{tipo}': {e}")

    # ── RPC e eventos (v4.0) ───────────────────────────────

    def _tratar_rpc(self, numero, msg):
        rid = str(msg.get('id', ''))[:64]
        cmd = str(msg.get('cmd', ''))[:80]
        args = msg.get('args')
        if not isinstance(args, dict):
            args = {}
        try:
            if not self.rpc:
                resp = {'sucesso': False, 'erro': 'RPC indisponível'}
            else:
                info = self._no._amigos.get(numero) if self._no else None
                chave = (info or {}).get('chave_publica', '')
                resp = self.rpc.executar(cmd, args, chave)
        except Exception as e:
            logger.error(f"tox rpc '{cmd}': {e}")
            resp = {'sucesso': False, 'erro': str(e)}
        self._enviar(numero, {'tipo': 'rpc_resp', 'id': rid,
                              'dados': resp})

    def _tratar_sync(self, numero, msg):
        """O cliente informa os hashes que já tem; só mandamos o que
        mudou. Primeira conexão: manda tudo uma vez."""
        hashes = msg.get('hashes')
        if not isinstance(hashes, dict):
            hashes = {}
        pub = self.publicador
        if not pub:
            return
        for topico, (h, dados) in pub.snapshot().items():
            if hashes.get(topico) != h:
                self._enviar(numero, {'tipo': 'evento', 'topico': topico,
                                      'hash': h, 'dados': dados})

    def broadcast_evento(self, topico, h, dados):
        """Empurra um tópico alterado a todos os clientes conectados."""
        no = self._no
        if not no:
            return
        for a in no.listar_amigos():
            if a['conectado'] and self._chave_autorizada(
                    a['chave_publica']):
                self._enviar(a['numero'], {
                    'tipo': 'evento', 'topico': topico,
                    'hash': h, 'dados': dados})

    def _enviar(self, numero, msg, cancelado=None):
        no = self._no
        if no:
            no.enviar(numero, msg, cancelado=cancelado)

    # ══════════════════════════════════════════════════════
    # TÚNEL TCP (porta externa + WebSocket)
    #
    # cliente -> servidor:
    #   tcp_abrir  {id, service_id, modo: 'porta'|'ws',
    #               [path, headers]  (só modo 'ws')}
    #   tcp_dados  {id, dados(b64)}
    #   tcp_fechar {id}
    # servidor -> cliente:
    #   tcp_aberto {id} | tcp_erro {id, mensagem}
    #   tcp_dados  {id, dados(b64)}
    #   tcp_fechar {id}
    #
    # modo 'porta': bytes crus até host:porta do serviço (o cliente
    #   fala o protocolo que quiser: Winbox, RDP, SSH, TLS...).
    # modo 'ws': o servidor envolve em TLS se o serviço é https e envia
    #   o handshake de upgrade; depois é um pipe de bytes.
    # ══════════════════════════════════════════════════════

    def _tcp_abrir(self, numero, msg):
        tid = msg.get('id')
        if not tid:
            return
        chave = (numero, tid)

        def erro(txt):
            try:
                self._enviar(numero, {'tipo': 'tcp_erro', 'id': tid,
                                      'mensagem': txt})
            except Exception:
                pass

        if chave in self._tcp:
            return
        if len([k for k in self._tcp if k[0] == numero]) \
                >= MAX_TUNEIS_POR_AMIGO:
            return erro('Muitos túneis simultâneos')

        modo = msg.get('modo', 'porta')
        sid = msg.get('service_id')
        srv = next((s for s in self.config.get('servicos', [])
                    if s['id'] == sid and s.get('ativo')), None)
        if not srv:
            return erro('Serviço indisponível (desativado no servidor)')
        if modo == 'ws':
            if srv['tipo'] != 'http':
                return erro('Serviço não é web')
        elif modo == 'porta':
            if not srv.get('porta_externa'):
                return erro('Porta externa não liberada para este '
                            'serviço')
        else:
            return erro('Modo inválido')

        if modo == 'ws':
            self._navegador_abriu_ws(sid, msg)
            logger.info(f"tox ws {msg.get('path', '')[:80]} (serviço "
                        f"{srv.get('nome')})")
        reg = {'sid': sid, 'sock': None, 'fila': queue.Queue(),
               'parar': threading.Event()}
        self._tcp[chave] = reg
        threading.Thread(
            target=self._processar_tcp,
            args=(numero, tid, dict(srv), modo, msg, reg),
            daemon=True, name='Tox-TCP'
        ).start()

    def _conectar_tcp(self, srv):
        """Conecta ao destino (host cadastrado + alternativos locais).
        Retorna (socket, host_usado)."""
        candidatos = self._hosts_candidatos(srv)
        ultimo = None
        for rodada in range(2):
            for host in candidatos:
                try:
                    s = socket.create_connection(
                        (host, int(srv['porta'])),
                        timeout=TIMEOUT_CONECTAR_BACKEND
                    )
                    s.setsockopt(socket.IPPROTO_TCP,
                                 socket.TCP_NODELAY, 1)
                    self._host_efetivo[srv['id']] = host
                    return s, host
                except OSError as e:
                    ultimo = e
            if rodada == 0:
                time.sleep(0.3)
        raise ultimo or RuntimeError('Falha ao conectar')

    def _montar_upgrade(self, srv, msg):
        """Reconstrói a requisição de upgrade WebSocket apontando para
        o backend (Host/Origin/Referer reescritos)."""
        caminho = _normalizar_caminho_http(str(msg.get('path', '/')))
        origem_backend = (f"{srv['esquema']}://{srv['host']}:"
                          f"{srv['porta']}")
        linhas = [f'GET {caminho} HTTP/1.1',
                  f"Host: {srv['host']}:{srv['porta']}"]
        hs = msg.get('headers') or []
        itens = hs.items() if isinstance(hs, dict) else hs
        for par in itens:
            try:
                k, v = par[0], par[1]
            except Exception:
                continue
            k = re.sub(r'[\r\n:]', '', str(k)).strip()
            kl = k.lower()
            if not k or kl in ('host', 'content-length',
                               'transfer-encoding'):
                continue
            v = _sanitizar_valor_cabecalho(v)
            if kl == 'origin':
                v = origem_backend
            elif kl == 'referer':
                v = re.sub(r'^https?://[^/]+', origem_backend, v)
            linhas.append(f'{k}: {v}')
        return ('\r\n'.join(linhas) + '\r\n\r\n').encode('latin-1',
                                                         'replace')

    def _processar_tcp(self, numero, tid, srv, modo, msg, reg):
        chave = (numero, tid)
        s = None
        host = ''
        t0 = time.time()
        cont = {'up': 0, 'down': 0, 'motivo': 'cliente fechou'}

        def enviar(tipo, **campos):
            self._enviar(numero, {'tipo': tipo, 'id': tid, **campos},
                         cancelado=reg['parar'])

        def enviar_erro(txt):
            logger.error(f"tox túnel '{srv.get('nome')}': {txt}")
            try:
                self._enviar(numero, {'tipo': 'tcp_erro', 'id': tid,
                                      'mensagem': txt})
            except Exception:
                pass

        try:
            try:
                s, host = self._conectar_tcp(srv)
            except ConnectionRefusedError:
                enviar_erro(f"Conexão recusada em {srv['host']}:"
                            f"{srv['porta']} (nada escutando / serviço "
                            f"desabilitado no equipamento).")
                return
            except (socket.timeout, TimeoutError):
                enviar_erro(f"Sem resposta de {srv['host']}:"
                            f"{srv['porta']} (timeout). Confira IP, "
                            f"rota e firewall do equipamento.")
                return
            except OSError as e:
                enviar_erro(f"Falha ao conectar em {srv['host']}:"
                            f"{srv['porta']}: {e}")
                return
            reg['sock'] = s
            log_tunel.info(f"'{srv.get('nome')}' conectou em {host}:"
                           f"{srv['porta']} (modo {modo})")
            if reg['parar'].is_set():
                return

            if modo == 'ws':
                if srv.get('esquema') == 'https':
                    ctx = ssl._create_unverified_context()
                    s = ctx.wrap_socket(s, server_hostname=host)
                    reg['sock'] = s
                s.sendall(self._montar_upgrade(srv, msg))
            s.settimeout(None)

            sock = s

            def escrever():
                try:
                    while not reg['parar'].is_set():
                        try:
                            d = reg['fila'].get(timeout=1)
                        except queue.Empty:
                            continue
                        if d is None:
                            break
                        sock.sendall(d)
                        if cont['up'] == 0:
                            log_tunel.info(
                                f"'{srv.get('nome')}' 1º bloco cliente→"
                                f"destino entregue: {len(d)} B sha1:"
                                f"{hashlib.sha1(d).hexdigest()[:8]}")
                        cont['up'] += len(d)
                except Exception:
                    pass
                finally:
                    reg['parar'].set()
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except Exception:
                        pass

            threading.Thread(target=escrever, daemon=True,
                             name='Tox-TCP-W').start()

            enviar('tcp_aberto', host=host, porta=int(srv['porta']))

            while not reg['parar'].is_set():
                d = sock.recv(TAM_BLOCO_TUNEL)
                if not d:
                    cont['motivo'] = 'o DESTINO fechou a conexão'
                    break
                cont['down'] += len(d)
                enviar('tcp_dados',
                       dados=base64.b64encode(d).decode())
        except Exception as e:
            cont['motivo'] = f'erro: {e}'
            if not reg['parar'].is_set():
                logger.error(f"tox túnel {srv.get('nome')}: {e}")
                enviar_erro(f'Erro no túnel: {e}')
        finally:
            reg['parar'].set()
            log_tunel.info(
                f"'{srv.get('nome')}' {host}:{srv.get('porta')} encerrado "
                f"após {time.time() - t0:.1f}s: cliente→destino "
                f"{cont['up']} B, destino→cliente {cont['down']} B; "
                f"motivo: {cont['motivo']}")
            try:
                reg['fila'].put_nowait(None)
            except Exception:
                pass
            for objeto in (reg.get('sock'), s):
                if objeto is not None:
                    try:
                        objeto.close()
                    except Exception:
                        pass
            try:
                self._enviar(numero, {'tipo': 'tcp_fechar', 'id': tid})
            except Exception:
                pass
            self._tcp.pop(chave, None)

    def _fechar_tcp(self, chave):
        reg = self._tcp.get(chave)
        if not reg:
            return
        reg['parar'].set()
        try:
            reg['fila'].put_nowait(None)
        except Exception:
            pass
        s = reg.get('sock')
        if s is not None:
            try:
                s.shutdown(socket.SHUT_RDWR)   # desbloqueia o recv()
            except Exception:
                pass

    def _fechar_tuneis(self, numero=None, sid=None):
        """Fecha túneis (todos / de um amigo / de um serviço)."""
        for chave, reg in list(self._tcp.items()):
            if numero is not None and chave[0] != numero:
                continue
            if sid is not None and reg.get('sid') != sid:
                continue
            self._fechar_tcp(chave)

    # ══════════════════════════════════════════════════════
    # PROXY HTTP EM STREAMING
    #
    # cliente -> servidor:
    #   http_abrir {id, service_id, method, path, headers, tem_corpo}
    #   http_corpo {id, dados(b64)} ... http_corpo_fim {id}  (se corpo)
    #   http_cancelar {id}
    # servidor -> cliente:
    #   http_resposta_inicio {id, status, headers}
    #   http_resposta_dados {id, dados(b64)} (N vezes)
    #   http_resposta_fim {id} | http_resposta_erro {id, mensagem}
    # ══════════════════════════════════════════════════════

    def _limpar_req(self, chave):
        reg = self._reqs.pop(chave, None)
        if not reg:
            return
        if reg.get('fh'):
            try:
                reg['fh'].close()
            except Exception:
                pass
        if reg.get('arquivo'):
            try:
                os.remove(reg['arquivo'])
            except OSError:
                pass

    def _iniciar_proxy(self, numero, req_id):
        threading.Thread(
            target=self._processar_proxy, args=(numero, req_id),
            daemon=True, name='Tox-HTTP'
        ).start()

    def _http_abrir(self, numero, msg):
        req_id = msg.get('id')
        if not req_id:
            return
        chave = (numero, req_id)

        if len([k for k in self._reqs if k[0] == numero]) \
                >= MAX_REQS_SIMULTANEAS_POR_AMIGO:
            self._enviar(numero, {
                'tipo': 'http_resposta_erro', 'id': req_id,
                'mensagem': 'Muitas transferências simultâneas'
            })
            return

        meta = {
            'metodo': str(msg.get('method', 'GET')).upper(),
            'path': str(msg.get('path', '/')),
            'headers': msg.get('headers') or {},
            'service_id': msg.get('service_id'),
        }
        reg = {
            'meta': meta, 'arquivo': None, 'fh': None,
            'tam': 0, 'cancelado': threading.Event(),
            'iniciado': False,
        }

        if msg.get('tem_corpo'):
            try:
                fd, caminho = tempfile.mkstemp(
                    prefix='corpo_', dir=self._tmp_dir()
                )
                os.close(fd)
                reg['arquivo'] = caminho
                reg['fh'] = open(caminho, 'ab')
            except Exception as e:
                logger.error(f"tox http_abrir temp: {e}")
                self._enviar(numero, {
                    'tipo': 'http_resposta_erro', 'id': req_id,
                    'mensagem': 'Erro interno no servidor (disco)'
                })
                return
            self._reqs[chave] = reg
        else:
            reg['iniciado'] = True      # nunca iniciar 2x
            self._reqs[chave] = reg
            self._iniciar_proxy(numero, req_id)

    def _http_corpo(self, numero, msg):
        chave = (numero, msg.get('id'))
        reg = self._reqs.get(chave)
        if not reg or not reg.get('fh'):
            return
        try:
            bloco = base64.b64decode(msg.get('dados', ''))
        except Exception:
            return
        reg['tam'] += len(bloco)
        if reg['tam'] > TAM_MAX_CORPO_DISCO:
            logger.error("tox http corpo: limite de upload excedido")
            self._enviar(numero, {
                'tipo': 'http_resposta_erro', 'id': msg.get('id'),
                'mensagem': 'Arquivo excede o limite do servidor'
            })
            self._limpar_req(chave)
            return
        try:
            reg['fh'].write(bloco)
        except Exception as e:
            logger.error(f"tox http corpo write: {e}")

    def _http_corpo_fim(self, numero, msg):
        chave = (numero, msg.get('id'))
        with self._lock:
            reg = self._reqs.get(chave)
            # ignora se já iniciado (evita a 2ª thread que duplicava
            # dados) ou se foi cancelado.
            if not reg or reg.get('iniciado') or \
                    reg['cancelado'].is_set():
                return
            reg['iniciado'] = True
        if reg.get('fh'):
            try:
                reg['fh'].close()
            except Exception:
                pass
            reg['fh'] = None
        self._iniciar_proxy(numero, msg.get('id'))

    def _http_cancelar(self, numero, msg):
        chave = (numero, msg.get('id'))
        with self._lock:
            reg = self._reqs.get(chave)
            if not reg:
                return
            reg['cancelado'].set()
            ja_iniciado = reg.get('iniciado')
            conn = reg.get('conn')
        if conn is not None:
            # desbloqueia a thread presa em read/getresponse
            self._fechar_conn_forcado(conn)
        if not ja_iniciado:
            # upload interrompido: descarta (nunca processar parcial)
            self._limpar_req(chave)

    def _fechar_conn_forcado(self, conn):
        try:
            if conn.sock:
                conn.sock.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        try:
            conn.close()
        except Exception:
            pass

    def _nova_conexao(self, srv, host):
        if srv['esquema'] == 'https':
            return http.client.HTTPSConnection(
                host, srv['porta'], timeout=TIMEOUT_CONECTAR_BACKEND,
                context=ssl._create_unverified_context()
            )
        return http.client.HTTPConnection(
            host, srv['porta'], timeout=TIMEOUT_CONECTAR_BACKEND
        )

    def _conectar_e_enviar(self, srv, metodo, caminho, cab,
                           arquivo, tam_corpo, reg):
        """Conecta ao backend (host cadastrado + alternativos locais),
        envia cabeçalhos e corpo. Retry com backoff em recusa. Timeout
        de conexão = candidato falhou (tenta o próximo; não repete a
        rodada se só houve timeout). Retorna (conexão, host_usado)."""
        candidatos = self._hosts_candidatos(srv)
        ultimo_erro = None
        for rodada in range(RETRY_CONEXAO_RECUSADA):
            houve_recusa = False
            for host in candidatos:
                if reg['cancelado'].is_set():
                    raise RuntimeError('Cancelado pelo cliente')
                conn = None
                try:
                    conn = self._nova_conexao(srv, host)
                    reg['conn'] = conn      # permite cancelar de fora
                    conn.putrequest(metodo, caminho, skip_host=False,
                                    skip_accept_encoding=True)
                    for k, v in cab.items():
                        conn.putheader(k, v)
                    if arquivo and tam_corpo > 0:
                        conn.putheader('Content-Length',
                                       str(tam_corpo))
                    conn.endheaders()
                    if conn.sock:
                        conn.sock.settimeout(60)

                    if arquivo and tam_corpo > 0:
                        with open(arquivo, 'rb') as f:
                            while True:
                                if reg['cancelado'].is_set():
                                    raise RuntimeError(
                                        'Cancelado pelo cliente')
                                bloco = f.read(TAM_BLOCO_STREAM)
                                if not bloco:
                                    break
                                conn.send(bloco)

                    if self._host_efetivo.get(srv['id']) != host:
                        self._host_efetivo[srv['id']] = host
                    return conn, host

                except (ConnectionRefusedError,
                        ConnectionResetError) as e:
                    ultimo_erro = e
                    houve_recusa = True
                    self._fechar_conn_forcado(conn) if conn else None
                    continue
                except (socket.timeout, TimeoutError) as e:
                    ultimo_erro = e
                    self._fechar_conn_forcado(conn) if conn else None
                    continue
                except Exception:
                    self._fechar_conn_forcado(conn) if conn else None
                    raise
            if not houve_recusa:
                break
            if rodada < RETRY_CONEXAO_RECUSADA - 1:
                time.sleep(RETRY_CONEXAO_ESPERAS[
                    min(rodada, len(RETRY_CONEXAO_ESPERAS) - 1)])
        raise ultimo_erro or RuntimeError('Falha ao conectar ao serviço')

    # ── Cockpit: segura a sessão enquanto a página carrega ─────
    def _segurar_sessao_ws(self, srv, host, caminho_ws, cookie):
        """O Cockpit destrói a sessão se nenhum WebSocket abrir em
        ~30 s após o login. Pelo Tox a página demora mais; aqui abrimos
        um WebSocket LOCAL (sem latência) com o cookie recém-criado e
        o mantemos até o navegador abrir o dele (ou SEGURAR_SESSAO_S)."""
        chave = (srv['id'], cookie)
        with self._seg_lock:
            if chave in self._seg_sessoes:
                return
            ev = threading.Event()
            self._seg_sessoes[chave] = ev

        def run():
            s = None
            try:
                s = socket.create_connection(
                    (host, int(srv['porta'])),
                    timeout=TIMEOUT_CONECTAR_BACKEND)
                if srv.get('esquema') == 'https':
                    s = ssl._create_unverified_context().wrap_socket(
                        s, server_hostname=host)
                key = base64.b64encode(os.urandom(16)).decode()
                origem = f"{srv['esquema']}://{host}:{srv['porta']}"
                req = (f"GET {caminho_ws} HTTP/1.1\r\n"
                       f"Host: {host}:{srv['porta']}\r\n"
                       "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                       f"Sec-WebSocket-Key: {key}\r\n"
                       "Sec-WebSocket-Version: 13\r\n"
                       "Sec-WebSocket-Protocol: cockpit1\r\n"
                       f"Origin: {origem}\r\nCookie: {cookie}\r\n\r\n")
                s.sendall(req.encode('latin-1', 'replace'))
                s.settimeout(5)
                resp = b''
                while b'\r\n\r\n' not in resp and len(resp) < 16384:
                    d = s.recv(4096)
                    if not d:
                        break
                    resp += d
                if b' 101 ' not in resp.split(b'\r\n', 1)[0] + b' ':
                    logger.info("tox cockpit: sessão local não abriu WS "
                                f"({resp[:40]!r})")
                    return
                s.sendall(_quadro_ws_texto(
                    '\n{"command":"init","version":1}'))
                logger.info(f"tox cockpit: segurando sessão de "
                            f"{srv['nome']} até o navegador abrir o WS")
                fim = time.time() + SEGURAR_SESSAO_S
                s.settimeout(1)
                while time.time() < fim:
                    if ev.is_set():
                        time.sleep(SEGURAR_APOS_NAVEGADOR_S)
                        break
                    try:
                        d = s.recv(65536)
                        if not d:
                            break
                    except socket.timeout:
                        continue
            except Exception as e:
                logger.info(f"tox cockpit segurar sessão: {e}")
            finally:
                if s:
                    try:
                        s.close()
                    except Exception:
                        pass
                with self._seg_lock:
                    self._seg_sessoes.pop(chave, None)

        threading.Thread(target=run, daemon=True,
                         name='Tox-SessaoWS').start()

    def _navegador_abriu_ws(self, sid, msg):
        """Navegador abriu o próprio WebSocket: libera o holder."""
        try:
            hs = msg.get('headers') or []
            itens = hs.items() if isinstance(hs, dict) else hs
            ck = ''
            for par in itens:
                if str(par[0]).lower() == 'cookie':
                    ck = str(par[1])
            if not ck:
                return
            with self._seg_lock:
                for (s_id, cookie), ev in self._seg_sessoes.items():
                    if s_id == sid and cookie in ck:
                        ev.set()
        except Exception:
            pass

    def _processar_proxy(self, numero, req_id):
        """Thread própria: conecta no serviço local, envia o corpo
        (do disco) e repassa a resposta em tempo real. QUALQUER falha
        aborta a transferência com erro (nunca 'fim' falso)."""
        chave = (numero, req_id)
        reg = self._reqs.get(chave)
        if not reg:
            return
        meta = reg['meta']

        def enviar(tipo, **campos):
            self._enviar(numero, {'tipo': tipo, 'id': req_id,
                                  **campos}, cancelado=reg['cancelado'])

        def enviar_erro(mensagem):
            try:
                self._enviar(numero, {'tipo': 'http_resposta_erro',
                                      'id': req_id,
                                      'mensagem': mensagem})
            except Exception:
                pass

        srv = self._servico_ativo(meta['service_id'], 'http')
        if not srv:
            enviar_erro('Serviço indisponível')
            self._limpar_req(chave)
            return

        caminho = meta['path']
        if not caminho.startswith('/'):
            enviar_erro('Caminho inválido')
            self._limpar_req(chave)
            return
        try:
            caminho = _normalizar_caminho_http(caminho)
        except Exception as e:
            logger.error(f"tox normalizar caminho '{meta['path']}': {e}")
            enviar_erro('Caminho inválido')
            self._limpar_req(chave)
            return

        metodo = meta['metodo']
        if metodo not in ('GET', 'POST', 'PUT', 'DELETE', 'HEAD',
                          'PATCH', 'OPTIONS'):
            enviar_erro('Método não permitido')
            self._limpar_req(chave)
            return

        origem_backend = (f"{srv['esquema']}://{srv['host']}:"
                          f"{srv['porta']}")
        ocultos = {'host', 'connection', 'keep-alive', 'content-length',
                   'transfer-encoding', 'upgrade', 'expect'}
        cab = {}
        hs = meta.get('headers') or {}
        itens = hs.items() if isinstance(hs, dict) else hs
        for k, v in itens:
            kl = str(k).lower()
            if kl in ocultos:
                continue
            v = _sanitizar_valor_cabecalho(v)
            if kl == 'origin':
                v = origem_backend
            elif kl == 'referer':
                v = re.sub(r'^https?://[^/]+', origem_backend, v)
            cab[str(k)] = v

        arquivo = reg.get('arquivo')
        tam_corpo = reg.get('tam', 0)

        sem = self._semaforo_servico(srv['id'])
        adquiriu = False
        fim_espera = time.time() + TIMEOUT_ESPERAR_VAGA_CONEXAO
        while time.time() < fim_espera:
            if reg['cancelado'].is_set():
                break
            if sem.acquire(timeout=1):
                adquiriu = True
                break
        if not adquiriu:
            if not reg['cancelado'].is_set():
                enviar_erro('Serviço local sobrecarregado (muitas '
                            'conexões simultâneas). Tente novamente '
                            'em instantes.')
            self._limpar_req(chave)
            return

        conn = None
        try:
            conn, _host = self._conectar_e_enviar(
                srv, metodo, caminho, cab, arquivo, tam_corpo, reg
            )

            if conn.sock:
                conn.sock.settimeout(TIMEOUT_ESPERAR_CABECALHOS)
            resposta = conn.getresponse()

            hosts_loc = ({h.lower() for h in
                          self._hosts_candidatos(srv)} | {'localhost'})
            cabecalhos = []
            esperado = None
            for k, v in resposta.getheaders():
                kl = k.lower()
                if kl in ('transfer-encoding', 'connection',
                          'keep-alive'):
                    continue
                if kl == 'location':
                    v = _reescrever_location(v, hosts_loc)
                elif kl == 'set-cookie':
                    v = _ajustar_set_cookie(v)
                elif kl == 'content-length':
                    try:
                        esperado = int(v)
                    except ValueError:
                        pass
                cabecalhos.append([k, v])
            if (metodo == 'HEAD' or resposta.status in (204, 304) or
                    100 <= resposta.status < 200):
                esperado = None

            enviar('http_resposta_inicio', status=resposta.status,
                   headers=cabecalhos)

            # diagnóstico + segurar sessão do Cockpit
            _cam0 = caminho.split('?', 1)[0]
            if (resposta.status >= 400 or _cam0.endswith('/login')):
                logger.info(f"tox proxy {metodo} {_cam0} -> "
                            f"{resposta.status}")
            if (_cam0.endswith('/cockpit/login') and
                    resposta.status == 200):
                for k, v in cabecalhos:
                    if k.lower() == 'set-cookie':
                        par = v.split(';', 1)[0].strip()
                        if par.lower().startswith(
                                ('cockpit=', 'machine-cockpit')):
                            self._segurar_sessao_ws(
                                dict(srv), _host,
                                _cam0[:-len('login')] + 'socket', par)

            if conn.sock:
                conn.sock.settimeout(TIMEOUT_LEITURA_SEM_DADOS)
            total = 0
            while True:
                if reg['cancelado'].is_set():
                    break
                # read1: devolve o que já chegou (não espera encher)
                bloco = resposta.read1(TAM_BLOCO_STREAM)
                if not bloco:
                    break
                total += len(bloco)
                enviar('http_resposta_dados',
                       dados=base64.b64encode(bloco).decode())

            if not reg['cancelado'].is_set():
                if esperado is not None and total != esperado:
                    raise RuntimeError(
                        f'Resposta incompleta do serviço local '
                        f'({total}/{esperado} bytes)')
                enviar('http_resposta_fim')

        except Exception as e:
            if not reg['cancelado'].is_set():
                logger.error(f"tox proxy http {meta.get('path')}: {e}")
                if isinstance(e, (socket.timeout, TimeoutError)):
                    enviar_erro(
                        "O serviço local não respondeu a tempo "
                        "(timed out). Se a porta é de um container "
                        "Docker, verifique as regras 'Tox:docker:*' "
                        "no firewall e use o botão 'Testar'.")
                elif isinstance(e, ConnectionRefusedError):
                    enviar_erro(
                        f"Conexão recusada em {srv['host']}:"
                        f"{srv['porta']} (nada escutando nessa porta). "
                        f"Confira porta/IP/esquema do serviço "
                        f"(use 'testar serviço' ou 'ss -ltnp').")
                else:
                    enviar_erro(f'Erro no serviço local: {e}')
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass
            sem.release()
            self._limpar_req(chave)

    # ══════════════════════════════════════════════════════
    # SSH (inalterado)
    # ══════════════════════════════════════════════════════

    def _ssh_abrir(self, numero, msg):
        sid = msg.get('session_id')
        chave = (numero, sid)

        def erro(txt):
            self._enviar(numero, {'tipo': 'ssh_erro',
                                  'session_id': sid, 'mensagem': txt})

        if not PARAMIKO_OK:
            return erro('paramiko não instalado no servidor')
        srv = next((s for s in self.config.get('servicos', [])
                    if s['tipo'] == 'ssh' and s.get('ativo')), None)
        if not srv:
            return erro('SSH desativado no servidor')
        if len([k for k in self._ssh if k[0] == numero]) >= 3:
            return erro('Limite de sessões SSH atingido')
        try:
            cli = paramiko.SSHClient()
            cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            cli.connect(srv['host'], port=srv['porta'],
                        username=msg.get('usuario'),
                        password=msg.get('senha'), timeout=10,
                        allow_agent=False, look_for_keys=False)
            canal = cli.invoke_shell(term='xterm')
            canal.settimeout(0.0)
            self._ssh[chave] = (cli, canal)
            self._enviar(numero, {'tipo': 'ssh_aberto',
                                  'session_id': sid})
        except Exception as e:
            return erro(str(e))

        def ler():
            try:
                while chave in self._ssh and not canal.closed:
                    if canal.recv_ready():
                        d = canal.recv(2048)
                        if not d:
                            break
                        self._enviar(numero, {
                            'tipo': 'ssh_dados', 'session_id': sid,
                            'dados': base64.b64encode(d).decode()
                        })
                    else:
                        time.sleep(0.03)
            except Exception:
                pass
            finally:
                self._fechar_ssh(chave)
                try:
                    self._enviar(numero, {'tipo': 'ssh_fechado',
                                          'session_id': sid})
                except Exception:
                    pass

        threading.Thread(target=ler, daemon=True,
                         name='Tox-SSH').start()

    def _fechar_ssh(self, chave):
        par = self._ssh.pop(chave, None)
        if par:
            for obj in (par[1], par[0]):
                try:
                    obj.close()
                except Exception:
                    pass
