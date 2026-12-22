#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
rede_wifi.py - RRFS Servidores v4.0
Garante que o servidor sempre tenha internet (a rede nunca é desativada).

Candidatos, em ordem de prioridade escolhida pelo administrador:
    Wi-Fi salvos e CABO (o cabo entra na lista como qualquer rede)
    ... e, por último recurso, redes Wi-Fi ABERTAS visíveis.

Teste de saúde (a cada TICK s, só local):
    ping no GATEWAY  + ping em 1.1.1.1 (ou 9.9.9.9)
      gateway ok / internet ok      -> 'ok'
      gateway ok / internet falha   -> 'roteador_sem_internet'
      gateway falha                 -> 'sem_gateway'
Só depois de TEMPO_TESTE (5 min) sem internet a rede é considerada
caída e o servidor passa à próxima. Redes que falharam entram em
quarentena (COOLDOWN) para não ficar alternando.
Quando uma rede de MAIOR prioridade volta a aparecer (sinal bom), o
servidor tenta voltar para ela; se não tiver internet em
TEMPO_PROVA, retorna à anterior.

Usa NetworkManager (nmcli). Senhas ficam só no NetworkManager
(/etc/NetworkManager/system-connections, root 0600), nunca em JSON.
"""

import os
import re
import json
import time
import logging
import threading
import subprocess

logger = logging.getLogger('RRFS.Rede')

TICK = 10                 # s entre testes
TEMPO_TESTE = 300         # s sem internet antes de trocar de rede
TEMPO_PROVA = 90          # s p/ validar rede de maior prioridade
COOLDOWN = 600            # s de quarentena de rede que falhou
INTERVALO_SCAN = 90       # s entre varreduras (só se há algo melhor)
SINAL_MINIMO = 25         # % para tentar uma rede Wi-Fi
ALVOS_INTERNET = ('1.1.1.1', '9.9.9.9')
RE_IFACE = re.compile(r'^[A-Za-z0-9_.:-]{1,15}$')
PREFIXO_CON = 'rrfs-'


def _nmcli(args, timeout=30):
    """nmcli SEM shell (SSID/senha nunca são interpretados)."""
    try:
        r = subprocess.run(['nmcli'] + list(args), capture_output=True,
                           text=True, timeout=timeout,
                           env={**os.environ, 'LC_ALL': 'C.UTF-8',
                                'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'})
        return r.returncode == 0, r.stdout.strip(), r.stderr.strip()
    except FileNotFoundError:
        return False, '', 'nmcli não instalado'
    except Exception as e:
        return False, '', str(e)


def _campos(linha):
    """Divide linha do 'nmcli -t' respeitando '\\:'."""
    partes, atual, esc = [], '', False
    for ch in linha:
        if esc:
            atual += ch
            esc = False
        elif ch == '\\':
            esc = True
        elif ch == ':':
            partes.append(atual)
            atual = ''
        else:
            atual += ch
    partes.append(atual)
    return partes


def _ping(ip, iface, tentativas=2):
    for _ in range(tentativas):
        try:
            r = subprocess.run(
                ['ping', '-c', '1', '-W', '2', '-I', iface, ip],
                capture_output=True, timeout=6)
            if r.returncode == 0:
                return True
        except Exception:
            pass
    return False


def _rota_padrao():
    """[(iface, gateway, metrica)] ordenadas por métrica."""
    try:
        r = subprocess.run(['ip', '-j', 'route', 'show', 'default'],
                           capture_output=True, text=True, timeout=5)
        rotas = json.loads(r.stdout or '[]')
        saida = [(x.get('dev', ''), x.get('gateway', ''),
                  int(x.get('metric', 0))) for x in rotas if x.get('dev')]
        return sorted(saida, key=lambda t: t[2])
    except Exception:
        return []


def _carrier(iface):
    try:
        with open(f'/sys/class/net/{iface}/carrier') as f:
            return f.read().strip() == '1'
    except Exception:
        return False


class GerenciadorRede:

    def __init__(self, base_dir, tem_firewall=None):
        self.base_dir = base_dir
        self._path = os.path.join(base_dir, 'dados', 'rede.json')
        self._lock = threading.RLock()
        self.cfg = self._ler()
        self._rodando = False
        self._eventos = []
        # estado de execução
        self.estado = 'iniciando'
        self.atual = None             # id do candidato em uso
        self._sem_inet_desde = None
        self._quarentena = {}         # id -> ts até quando
        self._prova = None            # {'cand','anterior','inicio'}
        self._ult_scan = 0
        self._visiveis = []           # última varredura
        self._ult_ping = {'gw': None, 'inet': None}

    # ── persistência ──────────────────────────────────────
    def _ler(self):
        try:
            with open(self._path, 'r', encoding='utf-8') as f:
                cfg = json.load(f)
        except Exception:
            cfg = {}
        cfg.setdefault('ordem', [{'id': 'cabo', 'tipo': 'cabo'}])
        cfg.setdefault('abertas_ultimo_recurso', True)
        cfg.setdefault('segredos', {})   # senhas de redes ainda sem perfil
        return cfg

    def _salvar(self):
        try:
            tmp = self._path + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(self.cfg, f, indent=2, ensure_ascii=False)
            os.replace(tmp, self._path)
        except Exception as e:
            logger.error(f"rede salvar: {e}")

    def _log(self, msg):
        self._eventos.append(time.strftime('%d/%m %H:%M:%S ') + msg)
        del self._eventos[:-15]

    # ── descoberta de hardware ────────────────────────────
    def dispositivos(self):
        ok, out, _ = _nmcli(['-t', '-f', 'DEVICE,TYPE,STATE,CONNECTION',
                             'device'])
        res = []
        if ok:
            for ln in out.splitlines():
                d = _campos(ln)
                if len(d) >= 4 and d[1] in ('wifi', 'ethernet'):
                    res.append({'iface': d[0], 'tipo': d[1],
                                'estado': d[2], 'conexao': d[3]})
        return res

    def _ifaces(self, tipo):
        return [d['iface'] for d in self.dispositivos()
                if d['tipo'] == tipo]

    def varrer(self, forcar=False):
        """Redes Wi-Fi visíveis: [{ssid, sinal, seguranca, aberta}]."""
        wifis = self._ifaces('wifi')
        if not wifis:
            self._visiveis = []
            return []
        ok, out, _ = _nmcli(
            ['-t', '-f', 'SSID,SIGNAL,SECURITY', 'device', 'wifi', 'list',
             'ifname', wifis[0], '--rescan', 'yes' if forcar else 'auto'],
            timeout=40)
        melhores = {}
        if ok:
            for ln in out.splitlines():
                d = _campos(ln)
                if len(d) < 3 or not d[0]:
                    continue
                try:
                    sinal = int(d[1])
                except ValueError:
                    sinal = 0
                if d[0] not in melhores or sinal > melhores[d[0]]['sinal']:
                    melhores[d[0]] = {'ssid': d[0], 'sinal': sinal,
                                      'seguranca': d[2],
                                      'aberta': d[2].strip() in ('', '--')}
        self._visiveis = sorted(melhores.values(),
                                key=lambda x: -x['sinal'])
        self._ult_scan = time.time()
        return self._visiveis

    # ── gerência de redes salvas ──────────────────────────
    @staticmethod
    def _id_wifi(ssid):
        return 'wifi:' + ssid

    def adicionar_wifi(self, ssid, senha='', oculta=False):
        ssid = (ssid or '').strip()
        if not ssid or len(ssid) > 32:
            return {'sucesso': False, 'erro': 'SSID inválido'}
        if senha and not 8 <= len(senha) <= 63:
            return {'sucesso': False,
                    'erro': 'A senha WPA deve ter de 8 a 63 caracteres'}
        # v4.2: a rede é SALVA mesmo sem placa Wi-Fi (ex.: o HD vai para
        # outro servidor/notebook). Sem perfil possível, a senha fica
        # guardada (0600, disco criptografado) só até a placa aparecer.
        ok, pendente = self._criar_perfil(ssid, senha, oculta)
        if not ok and not pendente:
            return {'sucesso': False, 'erro': 'Falha ao salvar a rede'}
        with self._lock:
            if pendente:
                self.cfg['segredos'][ssid] = {'senha': senha,
                                              'oculta': bool(oculta)}
            ordem = self.cfg['ordem']
            cid = self._id_wifi(ssid)
            if not any(c['id'] == cid for c in ordem):
                # entra ANTES do cabo (o cabo vira alternativa)
                pos = next((i for i, c in enumerate(ordem)
                            if c['tipo'] == 'cabo'), len(ordem))
                ordem.insert(pos, {'id': cid, 'tipo': 'wifi',
                                   'ssid': ssid,
                                   'aberta': not bool(senha),
                                   'oculta': bool(oculta)})
            self._salvar()
        self._aplicar_prioridades()
        self._log(f"Rede '{ssid}' adicionada"
                  + (' (aguardando placa Wi-Fi)' if pendente else ''))
        msg = f"Rede '{ssid}' salva"
        if pendente:
            msg += (': este servidor não tem placa Wi-Fi agora; a rede será '
                    'usada automaticamente quando uma placa for detectada.')
        return {'sucesso': True, 'mensagem': msg}

    def _criar_perfil(self, ssid, senha, oculta):
        """-> (criou_no_NM, ficou_pendente)."""
        nome = PREFIXO_CON + ssid
        _nmcli(['connection', 'delete', nome])
        args = ['connection', 'add', 'type', 'wifi', 'con-name', nome,
                'ssid', ssid, 'connection.autoconnect', 'yes',
                'wifi.hidden', 'yes' if oculta else 'no']
        if senha:
            args += ['wifi-sec.key-mgmt', 'wpa-psk', 'wifi-sec.psk', senha]
        ok, _, err = _nmcli(args)
        return ok, (not ok)

    def _aplicar_pendentes(self):
        """Placa Wi-Fi apareceu: cria os perfis que estavam pendentes."""
        seg = self.cfg.get('segredos') or {}
        if not seg or not self._ifaces('wifi'):
            return
        for ssid, d in list(seg.items()):
            ok, _ = self._criar_perfil(ssid, d.get('senha', ''),
                                       d.get('oculta', False))
            if ok:
                with self._lock:
                    self.cfg['segredos'].pop(ssid, None)
                    self._salvar()
                self._log(f"Placa Wi-Fi detectada: rede '{ssid}' ativada")
        self._aplicar_prioridades()

    def remover_rede(self, cid):
        with self._lock:
            c = next((x for x in self.cfg['ordem'] if x['id'] == cid), None)
            if not c or c['tipo'] == 'cabo':
                return {'sucesso': False,
                        'erro': 'Rede não encontrada (o cabo não pode '
                                'ser removido)'}
            self.cfg['ordem'] = [x for x in self.cfg['ordem']
                                 if x['id'] != cid]
            self._salvar()
        _nmcli(['connection', 'delete', PREFIXO_CON + c['ssid']])
        with self._lock:
            self.cfg.get('segredos', {}).pop(c['ssid'], None)
            self._salvar()
        return {'sucesso': True, 'mensagem': 'Rede removida'}

    def ordenar(self, ids):
        with self._lock:
            atuais = {c['id']: c for c in self.cfg['ordem']}
            if (not isinstance(ids, list)
                    or set(ids) != set(atuais) or len(ids) != len(atuais)):
                return {'sucesso': False, 'erro': 'Lista de redes inválida'}
            self.cfg['ordem'] = [atuais[i] for i in ids]
            self._salvar()
        self._aplicar_prioridades()
        return {'sucesso': True, 'mensagem': 'Prioridade atualizada'}

    def definir_abertas(self, ativo):
        self.cfg['abertas_ultimo_recurso'] = bool(ativo)
        self._salvar()
        return {'sucesso': True}

    def _aplicar_prioridades(self):
        """Reflete a ordem no autoconnect-priority do NetworkManager
        (o NM também ajuda se este serviço estiver parado)."""
        ordem = self.cfg['ordem']
        for i, c in enumerate(ordem):
            if c['tipo'] == 'wifi':
                _nmcli(['connection', 'modify', PREFIXO_CON + c['ssid'],
                        'connection.autoconnect-priority',
                        str(100 - i)])

    # ── estado atual ──────────────────────────────────────
    def _ssid_atual(self):
        ok, out, _ = _nmcli(['-t', '-f', 'ACTIVE,SSID,SIGNAL', 'device',
                             'wifi'])
        if ok:
            for ln in out.splitlines():
                d = _campos(ln)
                if d and d[0] == 'yes':
                    try:
                        return d[1], int(d[2])
                    except (ValueError, IndexError):
                        return d[1], 0
        return '', 0

    def _candidato_do_iface(self, iface):
        if iface in self._ifaces('ethernet'):
            return 'cabo'
        ssid, _ = self._ssid_atual()
        return self._id_wifi(ssid) if ssid else None

    def _disponivel(self, c):
        """O candidato está ao alcance agora?"""
        if c['tipo'] == 'cabo':
            return any(_carrier(i) for i in self._ifaces('ethernet'))
        for v in self._visiveis:
            if v['ssid'] == c['ssid'] and v['sinal'] >= SINAL_MINIMO:
                return True
        # rede oculta: só dá para tentar
        return bool(c.get('oculta'))

    def _em_quarentena(self, cid):
        return self._quarentena.get(cid, 0) > time.time()

    # ── ações ─────────────────────────────────────────────
    def _conectar(self, c):
        """Sobe o candidato e dá a ele a menor métrica de rota."""
        try:
            if c['tipo'] == 'cabo':
                eth = next((i for i in self._ifaces('ethernet')
                            if _carrier(i)), None)
                if not eth:
                    return False
                ok, _, _ = _nmcli(['device', 'connect', eth], timeout=45)
                iface = eth
            else:
                if c.get('aberta_temporaria'):
                    ok, _, _ = _nmcli(
                        ['device', 'wifi', 'connect', c['ssid']],
                        timeout=45)
                else:
                    ok, _, _ = _nmcli(
                        ['connection', 'up', PREFIXO_CON + c['ssid']],
                        timeout=45)
                wifis = self._ifaces('wifi')
                iface = wifis[0] if wifis else ''
            if not ok or not iface:
                return False
            time.sleep(3)
            self._priorizar(iface)
            return True
        except Exception as e:
            logger.error(f"rede _conectar: {e}")
            return False

    def _priorizar(self, iface_escolhida):
        """Rota padrão sai pela interface escolhida (métrica menor);
        as outras ficam de standby."""
        if not RE_IFACE.match(iface_escolhida or ''):
            return
        for d in self.dispositivos():
            if d['estado'] != 'connected':
                continue
            metrica = '50' if d['iface'] == iface_escolhida else '700'
            _nmcli(['device', 'modify', d['iface'],
                    'ipv4.route-metric', metrica])

    def _lista_candidatos(self):
        cands = list(self.cfg['ordem'])
        if self.cfg.get('abertas_ultimo_recurso', True):
            for v in self._visiveis:
                if v['aberta'] and v['sinal'] >= SINAL_MINIMO and not any(
                        c.get('ssid') == v['ssid'] for c in cands):
                    cands.append({'id': 'aberta:' + v['ssid'],
                                  'tipo': 'wifi', 'ssid': v['ssid'],
                                  'aberta_temporaria': True})
        return cands

    def _escolher_e_conectar(self, ignorar=()):
        """Primeiro candidato disponível, fora de quarentena."""
        self.varrer(forcar=True)
        for c in self._lista_candidatos():
            if c['id'] in ignorar or self._em_quarentena(c['id']):
                continue
            if not self._disponivel(c):
                continue
            self._log(f"Conectando a {c.get('ssid') or 'cabo'}…")
            if self._conectar(c):
                self.atual = c['id']
                self._sem_inet_desde = time.time()  # inicia o teste
                return True
            self._quarentena[c['id']] = time.time() + 120
        return False

    # ── laço principal ────────────────────────────────────
    def iniciar(self):
        if self._rodando:
            return
        self._rodando = True
        ok, _, err = _nmcli(['--version'])
        if not ok:
            self.estado = 'sem_networkmanager'
            logger.error(f"rede: {err} (instale network-manager)")
            return
        self._aplicar_prioridades()
        threading.Thread(target=self._loop, daemon=True,
                         name='Rede').start()

    def parar(self):
        self._rodando = False

    def _loop(self):
        while self._rodando:
            try:
                self._tick()
            except Exception as e:
                logger.error(f"rede tick: {e}")
            time.sleep(TICK)

    def _tick(self):
        if self.cfg.get('segredos'):
            self._aplicar_pendentes()
        rotas = _rota_padrao()
        if not rotas:
            self._ult_ping = {'gw': None, 'inet': None}
            self.estado = 'desconectado'
            self._sem_inet_desde = None
            if not self._escolher_e_conectar():
                self.estado = 'procurando'
            return

        iface, gw, _ = rotas[0]
        cid = self._candidato_do_iface(iface)
        if cid and cid != self.atual:
            self.atual = cid     # NM conectou por conta própria

        gw_ok = bool(gw) and _ping(gw, iface)
        inet_ok = gw_ok and any(_ping(a, iface, 1) for a in ALVOS_INTERNET)
        self._ult_ping = {'gw': gw_ok, 'inet': inet_ok}

        if inet_ok:
            self.estado = 'ok'
            self._sem_inet_desde = None
            self._prova = None
            self._quarentena.pop(self.atual, None)
            self._tentar_melhorar()
            return

        # ── sem internet ──
        self.estado = ('roteador_sem_internet' if gw_ok
                       else 'sem_gateway')
        agora = time.time()
        if self._sem_inet_desde is None:
            self._sem_inet_desde = agora
            self._log(f"Sem internet ({self.estado}); testando por "
                      f"{TEMPO_TESTE // 60} min")

        # prova de rede melhor falhou -> volta rápido
        if self._prova and agora - self._prova['inicio'] > TEMPO_PROVA:
            falhou = self._prova['cand']
            self._quarentena[falhou] = agora + COOLDOWN
            ant = next((c for c in self._lista_candidatos()
                        if c['id'] == self._prova['anterior']), None)
            self._prova = None
            self._log("Rede preferida sem internet; voltando à anterior")
            if ant and self._conectar(ant):
                self.atual = ant['id']
                self._sem_inet_desde = agora
            return

        if agora - self._sem_inet_desde >= TEMPO_TESTE:
            self._log(f"Rede '{self.atual}' sem internet há "
                      f"{TEMPO_TESTE // 60} min; trocando")
            if self.atual:
                self._quarentena[self.atual] = agora + COOLDOWN
            ant = self.atual
            if not self._escolher_e_conectar(ignorar={ant} if ant else ()):
                self._sem_inet_desde = agora   # nada melhor: recomeça

    def _tentar_melhorar(self):
        """Existe candidato de MAIOR prioridade ao alcance? Tenta."""
        if self._prova or not self.atual:
            return
        cands = self._lista_candidatos()
        ids = [c['id'] for c in cands]
        if self.atual not in ids:
            return
        idx_atual = ids.index(self.atual)
        if idx_atual == 0:
            return
        if time.time() - self._ult_scan < INTERVALO_SCAN:
            return
        self.varrer(forcar=True)
        for c in self._lista_candidatos()[:idx_atual]:
            if self._em_quarentena(c['id']) or not self._disponivel(c):
                continue
            anterior = self.atual
            self._log(f"Rede preferida disponível: "
                      f"{c.get('ssid') or 'cabo'}")
            if self._conectar(c):
                self.atual = c['id']
                self._prova = {'cand': c['id'], 'anterior': anterior,
                               'inicio': time.time()}
                self._sem_inet_desde = time.time()
            else:
                self._quarentena[c['id']] = time.time() + COOLDOWN
            return

    # ── estado publicado (tópico 'rede') ──────────────────
    def obter_status(self):
        ssid, sinal = self._ssid_atual()
        rotas = _rota_padrao()
        iface = rotas[0][0] if rotas else ''
        ip = ''
        if iface:
            try:
                r = subprocess.run(
                    ['ip', '-4', '-o', 'addr', 'show', iface],
                    capture_output=True, text=True, timeout=5)
                m = re.search(r'inet (\S+)/', r.stdout)
                ip = m.group(1) if m else ''
            except Exception:
                pass
        em_wifi = iface in self._ifaces('wifi') if iface else False
        return {
            'estado': self.estado,
            'interface': iface,
            'tipo': 'wifi' if em_wifi else ('cabo' if iface else ''),
            'ssid': ssid if em_wifi else '',
            'sinal': (sinal // 10) * 10 if em_wifi else 0,   # quantizado
            'gateway': rotas[0][1] if rotas else '',
            'ip': ip,
            'gateway_ok': self._ult_ping['gw'],
            'internet_ok': self._ult_ping['inet'],
            'atual': self.atual,
            'dispositivos': self.dispositivos(),
            'wifi_presente': bool(self._ifaces('wifi')),
            'wifi_pendentes': sorted((self.cfg.get('segredos') or {})),
            'redes': [dict(c, quarentena=self._em_quarentena(c['id']))
                      for c in self.cfg['ordem']],
            'abertas_ultimo_recurso': self.cfg.get(
                'abertas_ultimo_recurso', True),
            'eventos': list(self._eventos),
        }

    def listar_visiveis(self):
        return {'sucesso': True, 'redes': self.varrer(forcar=True)}
