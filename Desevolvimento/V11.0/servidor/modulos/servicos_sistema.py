#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
servicos_sistema.py - RRFS Servidores v4.1
Serviços do Debian (systemd), logs e nome do servidor.

- listar(): todos os serviços (estado + se iniciam no boot). A BUSCA por
  nome é feita no cliente, sobre a lista em cache (instantânea, sem rede).
- acao(): iniciar / parar / reiniciar / ativar (no boot) / desativar.
- logs(): journalctl por serviço, sistema, kernel ou o log do RRFS.
- alterar_hostname(): hostnamectl + /etc/hosts.
Nada é executado por shell: os argumentos vão em lista (sem injeção).
"""

import os
import re
import logging
import subprocess

logger = logging.getLogger('RRFS.ServSys')

RE_UNIDADE = re.compile(r'^[A-Za-z0-9:_.@-]{1,120}\.service$')
RE_HOST = re.compile(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$')
ACOES = {
    'iniciar': ['start'], 'parar': ['stop'], 'reiniciar': ['restart'],
    'recarregar': ['reload-or-restart'],
    'ativar': ['enable'], 'desativar': ['disable'],
    'ativar_agora': ['enable', '--now'],
    'desativar_agora': ['disable', '--now'],
}
# parar/desativar estes cortaria o acesso remoto ou a rede
PROTEGIDOS = {'rrfs_servidores.service', 'networkmanager.service',
              'dbus.service', 'systemd-journald.service',
              'systemd-logind.service', 'systemd-udevd.service'}
MAX_LOG_BYTES = 300_000


def _sc(args, timeout=30):
    try:
        r = subprocess.run(['systemctl'] + args, capture_output=True,
                           text=True, timeout=timeout,
                           env={**os.environ, 'LC_ALL': 'C.UTF-8',
                                'SYSTEMD_COLORS': '0'})
        return r.returncode, r.stdout, r.stderr.strip()
    except Exception as e:
        return -1, '', str(e)


class ServicosSistema:

    def __init__(self, base_dir):
        self.base_dir = base_dir

    # ── lista ─────────────────────────────────────────────
    def listar(self):
        _, out, _ = _sc(['list-units', '--type=service', '--all',
                         '--plain', '--no-legend', '--no-pager'])
        itens = {}
        for ln in out.splitlines():
            p = ln.split(None, 4)
            if len(p) >= 4 and p[0].endswith('.service'):
                itens[p[0]] = {'n': p[0][:-8], 'ativo': p[2], 'sub': p[3],
                               'desc': p[4].strip() if len(p) > 4 else '',
                               'boot': ''}
        _, out, _ = _sc(['list-unit-files', '--type=service', '--plain',
                         '--no-legend', '--no-pager'])
        for ln in out.splitlines():
            p = ln.split()
            if len(p) >= 2 and p[0].endswith('.service'):
                it = itens.setdefault(
                    p[0], {'n': p[0][:-8], 'ativo': 'inactive',
                           'sub': 'dead', 'desc': '', 'boot': ''})
                it['boot'] = p[1]
        for k in [k for k in itens if k.endswith('@.service')]:
            itens.pop(k)                   # modelos (templates)
        return {'servicos': sorted(itens.values(), key=lambda x: x['n'])}

    @staticmethod
    def _unidade(nome):
        nome = (nome or '').strip()
        if not nome.endswith('.service'):
            nome += '.service'
        return nome if RE_UNIDADE.match(nome) else None

    def acao(self, nome, acao):
        u = self._unidade(nome)
        if not u:
            return {'sucesso': False, 'erro': 'Nome de serviço inválido'}
        if acao not in ACOES:
            return {'sucesso': False, 'erro': 'Ação inválida'}
        if (u.lower() in PROTEGIDOS and acao in (
                'parar', 'desativar', 'desativar_agora', 'reiniciar')):
            return {'sucesso': False,
                    'erro': 'Serviço protegido: derrubá-lo cortaria o '
                            'acesso remoto/rede. Faça pelo terminal.'}
        rc, _, err = _sc(ACOES[acao] + [u], timeout=90)
        if rc != 0:
            return {'sucesso': False, 'erro': err or f'falhou ({rc})'}
        return {'sucesso': True, 'mensagem': f'{u}: {acao} OK'}

    def detalhes(self, nome):
        u = self._unidade(nome)
        if not u:
            return {'sucesso': False, 'erro': 'Nome inválido'}
        _, out, _ = _sc(['status', u, '--no-pager', '-n', '0'])
        return {'sucesso': True, 'texto': out[-4000:]}

    # ── logs ──────────────────────────────────────────────
    def logs(self, fonte='sistema', unidade='', linhas=200,
             prioridade='', busca='', desde=''):
        try:
            linhas = max(10, min(int(linhas or 200), 2000))
        except (TypeError, ValueError):
            linhas = 200
        if fonte in ('rrfs', 'tuneis'):
            caminho = os.path.join(self.base_dir, 'dados', 'logs',
                                   'erros.log' if fonte == 'rrfs'
                                   else 'tuneis.log')
            try:
                with open(caminho, 'r', errors='replace') as f:
                    txt = f.read()[-MAX_LOG_BYTES:]
            except OSError:
                txt = ''
            ls = txt.splitlines()
        else:
            args = ['journalctl', '--no-pager', '-o', 'short-iso',
                    '-n', str(linhas * (4 if busca else 1))]
            if fonte == 'servico':
                u = self._unidade(unidade)
                if not u:
                    return {'sucesso': False, 'erro': 'Serviço inválido'}
                args += ['-u', u]
            elif fonte == 'kernel':
                args += ['-k']
            elif fonte == 'auth':
                args += ['_COMM=sshd', '_COMM=sudo', '_COMM=su']
            if prioridade in ('0', '1', '2', '3', '4', '5', '6', '7') \
                    or prioridade in ('err', 'warning', 'notice', 'info'):
                args += ['-p', prioridade]
            if desde and re.match(r'^[0-9:\- ]{4,20}$|^\d+ ?(min|h|d)$',
                                  desde):
                args += ['--since', desde]
            try:
                r = subprocess.run(args, capture_output=True, text=True,
                                   timeout=40, errors='replace')
                ls = r.stdout.splitlines()
            except Exception as e:
                return {'sucesso': False, 'erro': str(e)}
        if busca:
            b = busca.lower()
            ls = [x for x in ls if b in x.lower()]
        texto = '\n'.join(ls[-linhas:])[-MAX_LOG_BYTES:]
        return {'sucesso': True, 'texto': texto, 'linhas': len(ls)}

    # ── hostname ──────────────────────────────────────────
    def alterar_hostname(self, nome):
        nome = (nome or '').strip().lower()
        if not RE_HOST.match(nome):
            return {'sucesso': False,
                    'erro': 'Nome inválido: use letras minúsculas, números '
                            'e hífen (1 a 63 caracteres).'}
        try:
            r = subprocess.run(['hostnamectl', 'set-hostname', nome],
                               capture_output=True, text=True, timeout=20)
            if r.returncode != 0:
                return {'sucesso': False, 'erro': r.stderr.strip()}
            self._atualizar_hosts(nome)
            return {'sucesso': True,
                    'mensagem': f'Nome do servidor alterado para {nome}'}
        except Exception as e:
            logger.error(f"hostname: {e}")
            return {'sucesso': False, 'erro': str(e)}

    @staticmethod
    def _atualizar_hosts(nome):
        caminho = '/etc/hosts'
        with open(caminho, 'r', encoding='utf-8') as f:
            linhas = f.read().split('\n')
        nova = f'127.0.1.1\t{nome}'
        for i, ln in enumerate(linhas):
            if ln.startswith('127.0.1.1'):
                linhas[i] = nova
                break
        else:
            linhas.insert(1, nova)
        with open(caminho + '.rrfs.tmp', 'w', encoding='utf-8') as f:
            f.write('\n'.join(linhas))
        os.replace(caminho + '.rrfs.tmp', caminho)
