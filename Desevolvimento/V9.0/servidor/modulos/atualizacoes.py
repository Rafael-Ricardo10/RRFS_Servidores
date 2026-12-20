#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
atualizacoes.py - RRFS Servidores v4.0
Atualizações automáticas SEM reiniciar.

O disco é criptografado com LUKS: reiniciar exige alguém no local para
digitar a senha. Por isso:
  - nenhum reboot automático é feito (Automatic-Reboot "false");
  - serviços atualizados são reiniciados com needrestart (modo 'a');
  - se um kernel/biblioteca crítica exigir reboot, só AVISAMOS
    (/var/run/reboot-required) para o administrador decidir.
"""

import os
import re
import json
import logging
import threading
from datetime import datetime

from modulos.utils import executar_comando

logger = logging.getLogger('RRFS.Updates')

CRON = '/etc/cron.d/rrfs-updates'
APT_CONF = '/etc/apt/apt.conf.d/52rrfs-sem-reboot'
LOG = '/var/log/rrfs-update.log'

ENV = ('DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a '
       'NEEDRESTART_SUSPEND=0')
OPT = ('-o Dpkg::Options::=--force-confold '
       '-o Dpkg::Options::=--force-confdef')


class Atualizacoes:

    def __init__(self, base_dir):
        self.base_dir = base_dir
        self._path = os.path.join(base_dir, 'dados', 'atualizacoes.json')
        self._lock = threading.Lock()
        self._executando = False
        self.cfg = self._ler()

    def _ler(self):
        try:
            with open(self._path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception:
            return {'automatico': True, 'ultima_execucao': '',
                    'ultimo_resultado': ''}

    def _salvar(self):
        try:
            with open(self._path, 'w', encoding='utf-8') as f:
                json.dump(self.cfg, f, indent=2)
        except Exception as e:
            logger.error(f"atualizacoes salvar: {e}")

    # ── agendamento ───────────────────────────────────────
    def configurar_automatico(self, ativo=None):
        ativo = self.cfg.get('automatico', True) if ativo is None \
            else bool(ativo)
        try:
            with open(APT_CONF, 'w') as f:
                f.write('// RRFS: nunca reiniciar sozinho (LUKS)\n'
                        'Unattended-Upgrade::Automatic-Reboot "false";\n')
            if ativo:
                cron = (
                    '# RRFS - atualização automática (sem reboot)\n'
                    '0 2 * * * root apt-get update -qq >> '
                    f'{LOG} 2>&1\n'
                    f'0 3 * * * root {ENV} apt-get upgrade -y -qq {OPT} '
                    f'>> {LOG} 2>&1\n'
                    f'0 4 * * 0 root {ENV} apt-get autoremove -y -qq '
                    f'>> {LOG} 2>&1\n')
                with open(CRON, 'w') as f:
                    f.write(cron)
                os.chmod(CRON, 0o644)
            elif os.path.exists(CRON):
                os.remove(CRON)
            self.cfg['automatico'] = ativo
            self._salvar()
            return {'sucesso': True,
                    'mensagem': 'Atualização automática '
                                + ('ligada' if ativo else 'desligada')}
        except Exception as e:
            logger.error(f"atualizacoes configurar: {e}")
            return {'sucesso': False, 'erro': str(e)}

    # ── execução manual ───────────────────────────────────
    def executar_agora(self):
        with self._lock:
            if self._executando:
                return {'sucesso': False, 'erro': 'Já em execução'}
            self._executando = True
        threading.Thread(target=self._rodar, daemon=True,
                         name='Updates').start()
        return {'sucesso': True, 'mensagem': 'Atualização iniciada'}

    def _rodar(self):
        try:
            executar_comando('apt-get update -qq', timeout=300)
            r = executar_comando(
                f'{ENV} apt-get upgrade -y -qq {OPT}', timeout=3600)
            self.cfg['ultima_execucao'] = datetime.now().isoformat(
                timespec='minutes')
            self.cfg['ultimo_resultado'] = (
                'ok' if r['sucesso'] else
                (r['erro'] or 'falhou')[-160:])
            self._salvar()
        except Exception as e:
            logger.error(f"atualizacoes _rodar: {e}")
        finally:
            self._executando = False

    # ── estado (tópico 'atualizacoes') ────────────────────
    def _pendentes(self):
        r = executar_comando(
            'apt-get -s upgrade 2>/dev/null | grep -c "^Inst "',
            timeout=60)
        try:
            return int(r['saida'] or 0)
        except ValueError:
            return 0

    def obter_status(self):
        return {
            'automatico': self.cfg.get('automatico', True),
            'executando': self._executando,
            'ultima_execucao': self.cfg.get('ultima_execucao', ''),
            'ultimo_resultado': self.cfg.get('ultimo_resultado', ''),
            'pendentes': self._pendentes(),
            'reinicio_necessario': os.path.exists(
                '/var/run/reboot-required'),
        }
