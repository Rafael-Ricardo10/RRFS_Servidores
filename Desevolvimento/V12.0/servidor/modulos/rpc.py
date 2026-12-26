#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
rpc.py - RRFS Servidores v4.0
Tabela de comandos que o cliente (via Tox) pode executar e os TÓPICOS
de estado publicados. Tudo que antes eram rotas Flask/HTML virou
comando aqui; a interface fica 100% no cliente.

Comando: {"tipo":"rpc","id":"..","cmd":"firewall.adicionar","args":{..}}
Resposta: {"tipo":"rpc_resp","id":"..","dados":{"sucesso":true,...}}
"""

import os
import time
import socket
import logging
import threading

from modulos.utils import executar_comando
from modulos import disco_remoto

logger = logging.getLogger('RRFS.RPC')

VERSAO = '4.13'


# ══════════════════════════════════════════════════════════
# COLETA DE ESTADO DO SISTEMA (quantizada: só muda quando importa)
# ══════════════════════════════════════════════════════════

class ColetorSistema:

    def __init__(self):
        self._cpu_ant = None
        self._luks = None

    def _cpu(self):
        try:
            with open('/proc/stat') as f:
                v = [int(x) for x in f.readline().split()[1:8]]
            total, ocioso = sum(v), v[3] + v[4]
            ant, self._cpu_ant = self._cpu_ant, (total, ocioso)
            if not ant or total == ant[0]:
                return 0
            uso = 100 * (1 - (ocioso - ant[1]) / (total - ant[0]))
            return int(round(uso / 10.0) * 10)       # degraus de 10 %
        except Exception:
            return 0

    def _memoria(self):
        try:
            m = {}
            with open('/proc/meminfo') as f:
                for ln in f:
                    k, v = ln.split(':', 1)
                    m[k] = int(v.split()[0])
            total = m['MemTotal']
            usada = total - m.get('MemAvailable', m['MemFree'])
            return (int(round(100 * usada / total / 5.0) * 5),
                    round(total / 1048576, 1))
        except Exception:
            return 0, 0

    def _disco(self):
        try:
            st = os.statvfs('/')
            tot = st.f_blocks * st.f_frsize
            livre = st.f_bavail * st.f_frsize
            return (int(round(100 * (tot - livre) / tot / 2.0) * 2),
                    round(tot / 1073741824, 1))
        except Exception:
            return 0, 0

    def _boot_ts(self):
        try:
            with open('/proc/uptime') as f:
                up = float(f.read().split()[0])
            return int(round((time.time() - up) / 60.0) * 60)   # 1 min
        except Exception:
            return 0

    def _luks_ativo(self):
        if self._luks is None:
            r = executar_comando('lsblk -rno TYPE', timeout=10)
            self._luks = 'crypt' in r['saida'].split()
        return self._luks

    def coletar(self):
        mem_pct, mem_gb = self._memoria()
        disco_pct, disco_gb = self._disco()
        return {
            'versao': VERSAO,
            'hostname': socket.gethostname(),
            'boot_ts': self._boot_ts(),   # o cliente calcula o uptime
            'cpu_pct': self._cpu(),
            'mem_pct': mem_pct, 'mem_gb': mem_gb,
            'disco_pct': disco_pct, 'disco_gb': disco_gb,
            'luks': self._luks_ativo(),
        }


# ══════════════════════════════════════════════════════════
# COMANDOS
# ══════════════════════════════════════════════════════════

# comando -> tópicos reavaliados logo após a execução
TOPICOS_DO_NS = {
    'firewall': ('firewall',), 'tox': ('servicos', 'tox'),
    'clientes': ('clientes',), 'antivirus': ('antivirus',),
    'selinux': ('selinux',), 'hardware': ('hardware',),
    'rede': ('rede',), 'atualizacoes': ('atualizacoes',),
    'config': ('firewall', 'servicos', 'antivirus', 'rede'),
    'sisserv': ('servicos_sys',), 'sistema': ('sistema',),
    'disco': ('disco',), 'usuarios': ('usuarios',),
    'energia': ('energia',),
}


class RPC:

    def __init__(self, ctx):
        self.c = ctx
        self.publicador = None
        self.cmds = self._montar()

    def _montar(self):
        c = self.c
        fw, tox = c.firewall, c.tox
        g = lambda a, k, p=None: a.get(k, p)   # noqa: E731
        return {
            # ── firewall ──
            'firewall.adicionar': lambda a: fw.adicionar_regra(a),
            'firewall.remover':   lambda a: fw.remover_regra(
                a.get('id') or a.get('indice')),
            'firewall.pausar':    lambda a: fw.pausar_regra(
                a.get('id') or a.get('indice')),
            'firewall.reativar':  lambda a: fw.reativar_regra(
                a.get('id') or a.get('indice')),
            'firewall.editar':    lambda a: fw.editar_regra(a),
            'firewall.reparar':   lambda a: (fw.garantir_regras_base(),
                                             tox.reparar_firewall())[1],
            # ── serviços Tox ──
            'tox.servicos.testar':   lambda a: tox.testar_servico(
                g(a, 'id', '')),
            'tox.servicos.portas':   lambda a: tox.descobrir_portas(),
            'tox.servicos.adicionar': lambda a: tox.adicionar_servico(
                g(a, 'nome', ''), g(a, 'porta', 80),
                g(a, 'interface', 'localhost'),
                g(a, 'ip_destino_custom', ''), g(a, 'tipo', 'http'),
                g(a, 'esquema', 'http'), g(a, 'comentario', ''),
                g(a, 'porta_externa', False), g(a, 'porta_cliente')),
            'tox.servicos.editar':   lambda a: tox.editar_servico(
                g(a, 'id', ''), g(a, 'nome', ''), g(a, 'porta', 80),
                g(a, 'interface', 'localhost'),
                g(a, 'ip_destino_custom', ''), g(a, 'esquema'),
                g(a, 'comentario'), g(a, 'porta_externa'),
                g(a, 'porta_cliente')),
            'tox.servicos.remover':  lambda a: tox.remover_servico(
                g(a, 'id', '')),
            'tox.servicos.alternar': lambda a: tox.alternar_servico(
                g(a, 'id', '')),
            'tox.diagnostico':       lambda a: tox.obter_diagnostico(),
            'tox.nospam.renovar':    lambda a: tox.renovar_nospam(),
            'tox.nos.atualizar':     lambda a: tox.atualizar_nos_online(),
            'tox.nos.adicionar':     lambda a: tox.adicionar_no(
                g(a, 'ip', ''), g(a, 'porta', 33445),
                g(a, 'chave_publica', '')),
            'tox.nos.remover':       lambda a: tox.remover_no(
                g(a, 'indice')),
            # ── clientes autorizados ──
            'clientes.id_rrfs':   lambda a: tox.id_rrfs(),
            'clientes.aprovar':   lambda a: tox.aprovar_pedido(
                g(a, 'chave', '')),
            'clientes.rejeitar':  lambda a: tox.rejeitar_pedido(
                g(a, 'chave', '')),
            'clientes.revogar':   lambda a: tox.revogar_cliente(
                g(a, 'chave', '')),
            'clientes.renomear':  lambda a: tox.renomear_cliente(
                g(a, 'chave', ''), g(a, 'nome', '')),
            # ── antivírus ──
            'antivirus.instalar':   lambda a: c.antivirus.instalar(),
            'antivirus.atualizar_db': lambda a: c.antivirus.atualizar_banco(),
            'antivirus.escanear':   lambda a: c.antivirus.iniciar_scan(
                g(a, 'caminho', '/'), g(a, 'tipo', 'completo')),
            'antivirus.cancelar':   lambda a: c.antivirus.cancelar_scan(),
            'antivirus.scan_status': lambda a: {
                'sucesso': True, **c.antivirus.status_scan()},
            'antivirus.quarentena': lambda a: {
                'sucesso': True,
                'quarentena': c.antivirus.listar_quarentena()},
            'antivirus.restaurar':  lambda a: c.antivirus.restaurar_quarentena(
                g(a, 'id', '')),
            'antivirus.excluir':    lambda a: c.antivirus.remover_quarentena(
                g(a, 'id', '')),
            'antivirus.tempo_real': lambda a: (
                c.antivirus.configurar_protecao_tempo_real(
                    g(a, 'ativo', True))),
            'antivirus.caminho':    lambda a: c.antivirus.gerenciar_caminho(
                g(a, 'acao', 'adicionar'), g(a, 'caminho', '')),
            # ── AppArmor / SELinux ──
            'selinux.ativar':    lambda a: c.selinux.ativar(),
            'selinux.desativar': lambda a: c.selinux.desativar(),
            'selinux.perfis':    lambda a: {
                'sucesso': True, 'perfis': c.selinux.listar_perfis()},
            'selinux.perfil':    lambda a: c.selinux.gerenciar_perfil(
                g(a, 'perfil', ''), g(a, 'acao', 'enforce')),
            # ── proteção física ──
            'hardware.definir':  lambda a: c.hardware.definir(
                g(a, 'opcao', ''), g(a, 'ativo', False)),
            'hardware.usb_permitir': lambda a: c.hardware.permitir_usb(
                g(a, 'vidpid', ''), g(a, 'permitir', True)),
            # ── rede ──
            'rede.varrer':       lambda a: c.rede.listar_visiveis(),
            'rede.adicionar_wifi': lambda a: c.rede.adicionar_wifi(
                g(a, 'ssid', ''), g(a, 'senha', ''), g(a, 'oculta', False)),
            'rede.remover':      lambda a: c.rede.remover_rede(
                g(a, 'id', '')),
            'rede.ordenar':      lambda a: c.rede.ordenar(g(a, 'ids')),
            'rede.abertas':      lambda a: c.rede.definir_abertas(
                g(a, 'ativo', True)),
            # ── atualizações ──
            'atualizacoes.executar': lambda a: c.atualizacoes.executar_agora(),
            'atualizacoes.automatico': lambda a: (
                c.atualizacoes.configurar_automatico(g(a, 'ativo', True))),
            # ── importar / exportar ──
            'config.exportar':   lambda a: c.exportar(g(a, 'categorias')),
            'config.preview':    lambda a: c.preview(g(a, 'conteudo', '')),
            'config.importar':   lambda a: c.importar(
                g(a, 'conteudo', ''), g(a, 'categorias', [])),
            # ── serviços do Debian, logs, nome do servidor ──
            'sisserv.acao':      lambda a: c.servsys.acao(
                g(a, 'nome', ''), g(a, 'acao', '')),
            'sisserv.detalhes':  lambda a: c.servsys.detalhes(
                g(a, 'nome', '')),
            'logs.ler':          lambda a: c.servsys.logs(
                g(a, 'fonte', 'sistema'), g(a, 'unidade', ''),
                g(a, 'linhas', 200), g(a, 'prioridade', ''),
                g(a, 'busca', ''), g(a, 'desde', '')),
            'sistema.hostname':  lambda a: c.servsys.alterar_hostname(
                g(a, 'nome', '')),
            # ── gerenciador de arquivos ──
            'arq.listar':        lambda a: c.arquivos.listar(
                g(a, 'caminho', '/'), g(a, 'hash', '')),
            'arq.criar_pasta':   lambda a: c.arquivos.criar_pasta(
                g(a, 'caminho', '/'), g(a, 'nome', '')),
            'arq.renomear':      lambda a: c.arquivos.renomear(
                g(a, 'caminho', ''), g(a, 'nome', '')),
            'arq.copiar':        lambda a: c.arquivos.copiar(
                g(a, 'origens', []), g(a, 'destino', '/'),
                g(a, 'sobrescrever', False)),
            'arq.mover':         lambda a: c.arquivos.mover(
                g(a, 'origens', []), g(a, 'destino', '/'),
                g(a, 'sobrescrever', False)),
            'arq.deletar':       lambda a: c.arquivos.deletar(
                g(a, 'caminhos', [])),
            'arq.ler_texto':     lambda a: c.arquivos.ler_texto(
                g(a, 'caminho', '')),
            'arq.salvar_texto':  lambda a: c.arquivos.salvar_texto(
                g(a, 'caminho', ''), g(a, 'texto', '')),
            'arq.baixar_preparar': lambda a: c.arquivos.baixar_preparar(
                g(a, 'caminho', '')),
            'arq.baixar_bloco':  lambda a: c.arquivos.baixar_bloco(
                g(a, 'id', ''), g(a, 'off', 0)),
            'arq.baixar_fim':    lambda a: c.arquivos.baixar_fim(
                g(a, 'id', '')),
            'arq.enviar_iniciar': lambda a: c.arquivos.enviar_iniciar(
                g(a, 'destino', '/'), g(a, 'nome', ''),
                g(a, 'tamanho', 0), g(a, 'sobrescrever', False)),
            'arq.enviar_bloco':  lambda a: c.arquivos.enviar_bloco(
                g(a, 'id', ''), g(a, 'off', 0), g(a, 'dados', '')),
            'arq.enviar_fim':    lambda a: c.arquivos.enviar_fim(
                g(a, 'id', '')),
            'arq.enviar_cancelar': lambda a: c.arquivos.enviar_cancelar(
                g(a, 'id', '')),
            # ── segurança do disco (LUKS) ──
            'disco.alterar_senha': lambda a: c.disco.alterar_senha(
                g(a, 'atual', ''), g(a, 'nova', '')),
            'disco.remoto_ativar': lambda a: disco_remoto.ativar(
                c.disco, tox._carregar_nos(), a),
            'disco.remoto_renovar': lambda a: disco_remoto.renovar(
                c.disco, a),
            'disco.boot_aprovar': lambda a: disco_remoto.aprovar_boot(
                c.disco, a),
            'disco.chave_trocar': lambda a: disco_remoto.chave_trocar(
                c.disco, a),
            'disco.chave_confirmar': lambda a: disco_remoto.chave_confirmar(
                c.disco, a),
            'disco.remoto_medidas': lambda a: disco_remoto.medidas(
                c.disco, a),
            'disco.remoto_desativar': lambda a: disco_remoto.desativar(
                c.disco, a),
            # ── rede de guardiões ──
            'disco.guardiao_adicionar': lambda a: c.elo.adicionar(a),
            'disco.guardiao_remover': lambda a: c.elo.remover(a),
            'guarda.preparar':  lambda a: c.guarda.preparar(a),
            'guarda.ativar':    lambda a: c.guarda.ativar(a),
            'guarda.remover':   lambda a: c.guarda.remover(a),
            'guarda.atualizar': lambda a: c.guarda.atualizar(a),
            'guarda.estado':    lambda a: c.guarda.estado(a),
            # ── energia ──
            'energia.definir':   lambda a: c.energia.definir(
                bool(g(a, 'ativo', False))),
            # ── usuários do Debian ──
            'usuarios.criar':    lambda a: c.usuarios.criar(
                g(a, 'nome', ''), g(a, 'senha', ''), g(a, 'sudo', False)),
            'usuarios.senha':    lambda a: c.usuarios.senha(
                g(a, 'nome', ''), g(a, 'senha', '')),
            'usuarios.remover':  lambda a: c.usuarios.remover(
                g(a, 'nome', ''), bool(g(a, 'apagar_pasta', False))),
            'usuarios.grupo':    lambda a: c.usuarios.grupo(
                g(a, 'nome', ''), g(a, 'grupo', ''),
                bool(g(a, 'ativo', False))),
            'usuarios.bloquear': lambda a: c.usuarios.bloquear(
                g(a, 'nome', ''), bool(g(a, 'bloquear', True))),
            'usuarios.pasta':    lambda a: c.usuarios.pasta(
                g(a, 'nome', ''), str(g(a, 'modo', ''))),
            # ── utilidades ──
            'sistema.ping':      lambda a: {'sucesso': True,
                                            'ts': int(time.time())},
        }

    def executar(self, cmd, args, chave_cliente=''):
        if (cmd == 'clientes.revogar' and chave_cliente
                and str(args.get('chave', '')).upper()
                == chave_cliente.upper()):
            return {'sucesso': False,
                    'erro': 'Você não pode revogar o cliente que está '
                            'usando agora. Use outro cliente autorizado '
                            'para isso.'}
        fn = self.cmds.get(cmd)
        if not fn:
            return {'sucesso': False, 'erro': f"Comando desconhecido: {cmd}"}
        try:
            resp = fn(args)
        except Exception as e:
            logger.error(f"rpc {cmd}: {e}")
            return {'sucesso': False, 'erro': str(e)}
        if not isinstance(resp, dict):
            resp = {'sucesso': True, 'dados': resp}
        if self.publicador:
            for t in TOPICOS_DO_NS.get(cmd.split('.', 1)[0], ()):
                self.publicador.forcar(t)
        return resp
