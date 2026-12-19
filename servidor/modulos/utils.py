#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Utilitários compartilhados - RRFS Servidores v4.0"""

import os
import subprocess
import logging

logger = logging.getLogger('RRFS.Utils')


def executar_comando(comando, timeout=60):
    """Executa comando shell e retorna resultado"""
    try:
        env = os.environ.copy()
        env['PATH'] = (
            '/usr/local/sbin:/usr/local/bin:'
            '/usr/sbin:/usr/bin:/sbin:/bin'
        )
        r = subprocess.run(
            comando,
            shell=True,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env
        )
        return {
            'sucesso': r.returncode == 0,
            'saida': r.stdout.strip(),
            'erro': r.stderr.strip(),
            'codigo': r.returncode
        }
    except subprocess.TimeoutExpired:
        logger.error(f"Timeout ({timeout}s): {comando}")
        return {'sucesso': False, 'saida': '', 'erro': 'Timeout', 'codigo': -1}
    except Exception as e:
        logger.error(f"executar_comando: {e}")
        return {'sucesso': False, 'saida': '', 'erro': str(e), 'codigo': -1}
