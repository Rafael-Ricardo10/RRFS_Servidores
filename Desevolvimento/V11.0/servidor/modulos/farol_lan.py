#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
farol_lan.py - RRFS v4.1 - descoberta na rede local SEM internet

O Tox sozinho precisa de um nó conhecido para começar. Sem internet isso
só funciona pelo "local discovery" do Tox. Este farol é uma segunda via
simples: o servidor escuta UDP 33540; o cliente pergunta por broadcast
(b"RRFS?" + hash da chave Tox do servidor) e o servidor responde com seu
ID DHT, porta UDP e IPs de LAN. O cliente então faz bootstrap DIRETO
nesses IPs e o Tox conecta pela LAN, mesmo sem internet no site.

Só responde a quem sabe a chave pública Tox do servidor (hash de 8 bytes),
então varreduras aleatórias na rede não recebem resposta. A resposta
contém apenas dados que o próprio Tox já divulga na LAN; o conteúdo da
comunicação continua protegido pelas duas camadas de criptografia.
"""

import json
import socket
import hashlib
import logging
import threading

logger = logging.getLogger('RRFS.Farol')
PORTA_FAROL = 33540


def chamada(tox_pub_bytes):
    return b'RRFS?' + hashlib.sha256(tox_pub_bytes).digest()[:8]


class FarolServidor:

    def __init__(self, tox_pub_bytes, obter_dica):
        self._chamada = chamada(tox_pub_bytes)
        self._obter = obter_dica
        self._sock = None
        self._rodando = False

    def iniciar(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(('0.0.0.0', PORTA_FAROL))
            s.settimeout(1.0)
            self._sock = s
            self._rodando = True
            threading.Thread(target=self._loop, daemon=True,
                             name='Farol').start()
        except OSError as e:
            logger.error(f"farol: não abriu UDP {PORTA_FAROL}: {e}")

    def parar(self):
        self._rodando = False
        try:
            if self._sock:
                self._sock.close()
        except OSError:
            pass

    def _loop(self):
        while self._rodando:
            try:
                dados, origem = self._sock.recvfrom(256)
            except socket.timeout:
                continue
            except OSError:
                return
            if dados != self._chamada:
                continue
            try:
                d = self._obter()
                if d:
                    resp = json.dumps({
                        'dht_id': d['dht_id'], 'porta': d['porta'],
                        'ips': d['ips'][:6]}).encode()
                    self._sock.sendto(resp, origem)
            except Exception as e:
                logger.error(f"farol resposta: {e}")
