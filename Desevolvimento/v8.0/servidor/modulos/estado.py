#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
estado.py - RRFS Servidores v4.0
Publicador de estado por TÓPICOS com envio apenas quando MUDA.

- Cada tópico tem uma função "fonte" (lê o estado LOCAL, sem rede) e um
  intervalo de verificação. O hash do JSON é comparado ao anterior; só
  se mudou o tópico é empurrado aos clientes (evento).
- Cliente que (re)conecta manda 'sync' com os hashes que já tem e recebe
  apenas o que mudou. Não existe polling pela rede.
- Valores voláteis (CPU, memória) devem ser quantizados pela própria
  fonte para não gerar eventos inúteis.
"""

import json
import time
import hashlib
import logging
import threading

logger = logging.getLogger('RRFS.Estado')

# intervalo mínimo entre dois envios do MESMO tópico (agrupa rajadas)
INTERVALO_MIN_ENVIO = 2.0


class Publicador:

    def __init__(self, enviar_evento):
        """enviar_evento(topico, hash, dados) -> empurra aos clientes."""
        self._enviar = enviar_evento
        self._fontes = {}        # topico -> [funcao, intervalo, proximo]
        self._atual = {}         # topico -> (hash, dados)
        self._ult_envio = {}     # topico -> ts
        self._pendente = set()
        self._lock = threading.RLock()
        self._rodando = False

    def registrar(self, topico, funcao, intervalo):
        self._fontes[topico] = [funcao, float(intervalo), 0.0]

    @staticmethod
    def _hash(dados):
        bruto = json.dumps(dados, sort_keys=True, ensure_ascii=False,
                           separators=(',', ':'), default=str)
        return hashlib.sha1(bruto.encode('utf-8')).hexdigest()[:12]

    def _atualizar(self, topico, empurrar=True):
        fonte = self._fontes.get(topico)
        if not fonte:
            return False
        try:
            dados = fonte[0]()
        except Exception as e:
            logger.error(f"fonte '{topico}': {e}")
            return False
        h = self._hash(dados)
        with self._lock:
            anterior = self._atual.get(topico)
            if anterior and anterior[0] == h:
                return False
            self._atual[topico] = (h, dados)
        if empurrar:
            self._pendente.add(topico)
        return True

    def forcar(self, topico):
        """Reavalia já (ex.: depois de um comando do cliente)."""
        if topico in self._fontes:
            self._fontes[topico][2] = 0.0
            threading.Thread(target=self._atualizar, args=(topico,),
                             daemon=True).start()

    def snapshot(self):
        with self._lock:
            return dict(self._atual)

    def iniciar(self):
        if self._rodando:
            return
        self._rodando = True
        for t in list(self._fontes):          # estado inicial sem enviar
            self._atualizar(t, empurrar=False)
        threading.Thread(target=self._loop, daemon=True,
                         name='Estado').start()

    def parar(self):
        self._rodando = False

    def _loop(self):
        while self._rodando:
            agora = time.time()
            for t, f in list(self._fontes.items()):
                if agora >= f[2]:
                    f[2] = agora + f[1]
                    self._atualizar(t)
            for t in list(self._pendente):
                if agora - self._ult_envio.get(t, 0) < INTERVALO_MIN_ENVIO:
                    continue
                self._pendente.discard(t)
                with self._lock:
                    item = self._atual.get(t)
                if item:
                    self._ult_envio[t] = agora
                    try:
                        self._enviar(t, item[0], item[1])
                    except Exception as e:
                        logger.error(f"enviar evento '{t}': {e}")
            time.sleep(0.5)
