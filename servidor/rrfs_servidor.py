#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RRFS Servidores v4.2 - daemon (sem painel web, sem HTML, sem HTTPS)

Toda a administração é feita pelo CLIENTE, através do protocolo Tox:
sem IP público, sem domínio e sem terceiros.

Ordem de partida (importa para a segurança):
  1) firewall ligado (deny in/out) + regras base (DNS/HTTP/HTTPS/NTP/ping)
  2) proteção física aplicada (USB/teclado/mouse/vídeo, se configurada)
  3) gerenciador de rede (Wi-Fi/cabo, failover)
  4) Tox (regras UFW do Tox são criadas antes de abrir o nó)
  5) publicador de estado (só envia quando algo MUDA)

Uso:
    sudo python3 rrfs_servidor.py          # serviço
    sudo python3 rrfs_servidor.py --id     # mostra o ID Tox (pareamento)
"""

import os
import sys
import time
import signal
import threading
import logging

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DADOS_DIR = os.path.join(BASE_DIR, 'dados')
LOGS_DIR = os.path.join(DADOS_DIR, 'logs')
for _d in (DADOS_DIR, LOGS_DIR):
    os.makedirs(_d, exist_ok=True)

LOG_FILE = os.path.join(LOGS_DIR, 'erros.log')
_fh = logging.FileHandler(LOG_FILE, encoding='utf-8')
_fh.setLevel(logging.ERROR)
_fh.setFormatter(logging.Formatter(
    '[%(asctime)s] %(levelname)s %(name)s: %(message)s',
    datefmt='%d/%m/%Y %H:%M:%S'))
for _nome in ('paramiko', 'paramiko.transport', 'urllib3'):
    logging.getLogger(_nome).setLevel(logging.CRITICAL + 1)
_root = logging.getLogger()
_root.setLevel(logging.ERROR)
_root.handlers = [_fh]
logger = logging.getLogger('RRFS')

# log próprio dos túneis TCP (diagnóstico de Winbox, VNC, RDP...)
import logging.handlers as _lh
_ft = _lh.RotatingFileHandler(os.path.join(LOGS_DIR, 'tuneis.log'),
                              maxBytes=400_000, backupCount=2,
                              encoding='utf-8')
_ft.setFormatter(logging.Formatter('[%(asctime)s] %(message)s',
                                   datefmt='%d/%m %H:%M:%S'))
_lt = logging.getLogger('RRFS.Tunel')
_lt.setLevel(logging.INFO)
_lt.addHandler(_ft)
_lt.propagate = False

sys.path.insert(0, BASE_DIR)
from modulos.firewall_ufw import FirewallUFW          # noqa: E402
from modulos.tox_remoto import ToxManager              # noqa: E402
from modulos.antivirus import AntivirusManager         # noqa: E402
from modulos.selinux import SELinuxManager             # noqa: E402
from modulos.hardware_kernel import HardwareManager    # noqa: E402
from modulos.rede_wifi import GerenciadorRede          # noqa: E402
from modulos.atualizacoes import Atualizacoes          # noqa: E402
from modulos.servicos_sistema import ServicosSistema   # noqa: E402
from modulos.arquivos import Arquivos                  # noqa: E402
from modulos.disco_luks import DiscoLuks               # noqa: E402
from modulos.guardiao import Guarda, Elo               # noqa: E402
from modulos.usuarios import Usuarios                  # noqa: E402
from modulos.energia import Energia                    # noqa: E402
from modulos.estado import Publicador                  # noqa: E402
from modulos.rpc import RPC, ColetorSistema            # noqa: E402
from modulos import config_io                          # noqa: E402
from modulos import disco_remoto                       # noqa: E402


class Contexto:
    """Reúne os módulos e expõe exportar/importar ao RPC."""

    def __init__(self):
        self.firewall = FirewallUFW(BASE_DIR)
        self.tox = ToxManager(BASE_DIR)
        self.antivirus = AntivirusManager(BASE_DIR)
        self.selinux = SELinuxManager(BASE_DIR)
        self.hardware = HardwareManager()
        self.rede = GerenciadorRede(BASE_DIR)
        self.atualizacoes = Atualizacoes(BASE_DIR)
        self.servsys = ServicosSistema(BASE_DIR)
        self.arquivos = Arquivos(BASE_DIR)
        self.disco = DiscoLuks(BASE_DIR)
        self.guarda = Guarda(BASE_DIR, self.disco, self.tox._carregar_nos)
        self.elo = Elo(self.disco, self.tox._carregar_nos)
        self.usuarios = Usuarios()
        self.energia = Energia(BASE_DIR)
        self.tox.set_firewall(self.firewall)

    def exportar(self, categorias):
        return config_io.exportar_configuracoes(BASE_DIR, categorias)

    def preview(self, conteudo):
        return config_io.preview_importacao(conteudo)

    def importar(self, conteudo, categorias):
        return config_io.importar_configuracoes(
            BASE_DIR, conteudo, categorias, self.firewall, self.tox,
            self.hardware)


def mostrar_id():
    """Lê o ID Tox gravado pelo serviço (ou gera a identidade)."""
    caminho = os.path.join(DADOS_DIR, 'tox', 'rrfs_id.txt')
    for _ in range(30):
        if os.path.exists(caminho):
            with open(caminho, encoding='utf-8') as f:
                print(f.read().strip())
            return 0
        time.sleep(1)
    print('ID ainda não disponível (o serviço está rodando?).',
          file=sys.stderr)
    return 1


def _topicos(ctx):
    """Fontes de estado: lêem só dados LOCAIS."""
    fw, tox = ctx.firewall, ctx.tox
    sis = ColetorSistema()

    def t_firewall():
        st = fw.obter_status()
        st.pop('texto', None)
        return {'status': st, 'regras': fw.listar_regras_salvas(),
                'interfaces': fw.obter_interfaces_disponiveis()}

    def t_servicos():
        return {'servicos': tox.config.get('servicos', [])}

    def t_tox():
        s = tox.obter_status()
        return {k: s.get(k) for k in (
            'lib_ok', 'paramiko_ok', 'rodando', 'rede_status',
            'rede_texto', 'endereco', 'fw_ok', 'fw_problemas',
            'relay_tcp_porta', 'ips_anunciados', 'nos_bootstrap',
            'eventos') if k in s}

    return {
        'sistema':      (sis.coletar, 5),
        'firewall':     (t_firewall, 5),
        'servicos':     (t_servicos, 10),
        'tox':          (t_tox, 20),
        'clientes':     (tox.listar_clientes, 10),
        'rede':         (ctx.rede.obter_status, 10),
        'hardware':     (ctx.hardware.obter_status, 5),
        'antivirus':    (ctx.antivirus.obter_status, 5),
        'selinux':      (ctx.selinux.obter_status, 30),
        'atualizacoes': (ctx.atualizacoes.obter_status, 1800),
        'servicos_sys': (ctx.servsys.listar, 15),
        'disco':        (ctx.disco.obter_status, 60),
        'usuarios':     (ctx.usuarios.listar, 30),
        'energia':      (ctx.energia.obter_status, 10),
    }


def main():
    if os.geteuid() != 0:
        print('❌ Execute como root: sudo python3 rrfs_servidor.py')
        return 1
    if '--id' in sys.argv:
        return mostrar_id()

    print('RRFS Servidores v4.2 - acesso exclusivo via Tox (2 camadas)')
    ctx = Contexto()

    # 1) firewall ANTES de qualquer coisa de rede
    ctx.firewall.inicializar()
    ctx.firewall.garantir_regra_sistema()      # remove legado + base
    ctx.atualizacoes.configurar_automatico()

    # 2) proteção física
    try:
        ctx.hardware.reaplicar()
    except Exception as e:
        logger.error(f'hardware reaplicar: {e}')

    # 3) rede (Wi-Fi/cabo) e 4) Tox
    ctx.rede.iniciar()
    r = ctx.tox.restaurar()
    if not r.get('sucesso'):
        print(f"⚠️  Tox não iniciou: {r.get('erro', 'ver erros.log')}")

    # antivírus e energia: em segundo plano (podem instalar pacotes)
    ctx.antivirus.iniciar_automatico()
    threading.Thread(target=ctx.energia.iniciar, daemon=True,
                     name='Energia-ini').start()

    # rede de guardiões: proteger outros e manter os próprios em dia
    try:
        ctx.guarda.iniciar()
    except Exception as e:
        logger.error(f'guardião: {e}')
    threading.Thread(target=ctx.elo.loop, daemon=True, name='Elo').start()

    # 5) estado + RPC
    rpc = RPC(ctx)
    pub = Publicador(ctx.tox.broadcast_evento)
    for nome, (fonte, intervalo) in _topicos(ctx).items():
        pub.registrar(nome, fonte, intervalo)
    rpc.publicador = pub
    ctx.tox.rpc = rpc
    ctx.tox.publicador = pub
    pub.iniciar()

    # watcher de hardware (hotplug perdido) — leitura local, sem rede
    def _vigia():
        while True:
            time.sleep(15)
            try:
                ctx.hardware.reaplicar()
            except Exception as e:
                logger.error(f'vigia hardware: {e}')
    threading.Thread(target=_vigia, daemon=True, name='HW').start()

    def _vigia_fw():
        while True:
            time.sleep(120)
            try:
                ctx.energia.proteger_suspensao()
                ctx.firewall.verificar_integridade()
                if ctx.tox.obter_status().get('fw_problemas'):
                    ctx.tox.reparar_firewall()
            except Exception as e:
                logger.error(f'vigia firewall: {e}')
    threading.Thread(target=_vigia_fw, daemon=True, name='FW').start()

    # LUKS: conclui/cancela migração de hardware e mantém o GRUB protegido
    # (update-initramfs pode demorar: fora do caminho principal)
    threading.Thread(target=ctx.disco.pos_boot, daemon=True,
                     name='LUKS-pos').start()

    def _vigia_grub():
        while True:
            time.sleep(300)
            try:
                if ctx.disco.cfg.get('boot', {}).get('grub'):
                    ctx.disco.grub_corrigir()
            except Exception as e:
                logger.error(f'vigia grub: {e}')
    threading.Thread(target=_vigia_grub, daemon=True, name='GRUB').start()

    parar = {'v': False}

    def _sair(*_):
        parar['v'] = True
    signal.signal(signal.SIGTERM, _sair)
    signal.signal(signal.SIGINT, _sair)

    id_arq = os.path.join(DADOS_DIR, 'tox', 'rrfs_id.txt')
    if os.path.exists(id_arq):
        print('ID RRFS:', open(id_arq).read().strip())
    print(f'📋 Logs → {LOG_FILE}')

    while not parar['v']:
        time.sleep(1)

    pub.parar()
    try:          # foto do /boot no desligamento: atualização não é violação
        if ctx.disco.cfg.get('remoto'):
            disco_remoto.vigiar_boot(ctx.disco)
    except Exception as e:
        logger.error(f'foto do boot: {e}')
    ctx.rede.parar()
    ctx.tox.desativar()
    return 0


if __name__ == '__main__':
    sys.exit(main())
