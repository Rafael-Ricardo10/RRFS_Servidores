#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
energia.py - economia de energia do servidor (TLP + controle por carga)

Sempre, em qualquer computador: o servidor NUNCA suspende nem hiberna
(inclusive ao fechar a tampa de um notebook).

A economia de energia é desligada por padrão. Quando o administrador ativa:
  * instala tlp e tlp-rdw e grava /etc/tlp.d/50-rrfs.conf;
  * não economiza na rede (cabo, Wi-Fi, controladoras) nem em disco/USB;
  * um vigia mede CPU e placa de vídeo: com trabalho, libera a alta
    potência em poucos segundos; depois de 2 min parado, volta a economizar.

Universal: só mexe no que o computador oferece em /sys. Placas de vídeo
não são limitadas (elas já baixam o consumo sozinhas quando ociosas).
"""

import os
import glob
import json
import time
import shutil
import logging
import threading
import subprocess

from modulos.utils import executar_comando

logger = logging.getLogger('RRFS.Energia')

SYS = '/sys'
PROC = '/proc'
TLP_CONF = '/etc/tlp.d/50-rrfs.conf'
LOGIND_CONF = '/etc/systemd/logind.conf.d/99-rrfs-sem-suspensao.conf'
LOGIND_ANTIGO = '/etc/systemd/logind.conf.d/50-rrfs-sem-suspensao.conf'
# tipos de gabinete (DMI): portátil, laptop, notebook, sub-notebook, 2 em 1
GABINETE_NOTEBOOK = ('8', '9', '10', '11', '14', '30', '31', '32')
SEM_SUSPENSAO = ('sleep.target', 'suspend.target', 'hibernate.target',
                 'hybrid-sleep.target', 'suspend-then-hibernate.target')
APT = ('DEBIAN_FRONTEND=noninteractive apt-get '
       '-o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confold ')

INTERVALO = 3            # segundos entre medições
VOLTA_APOS = 120         # segundos parado para voltar a economizar
CPU_TOTAL = 20           # % de todos os núcleos
CPU_NUCLEO = 85          # % de um único núcleo (programa de 1 thread)
GPU_USO = 10             # %


def _ler(c, padrao=''):
    try:
        with open(c, encoding='utf-8', errors='replace') as f:
            return f.read().strip()
    except OSError:
        return padrao


def _escrever(c, valor):
    """Escreve no /sys só se for diferente."""
    if _ler(c) == str(valor):
        return True
    try:
        with open(c, 'w') as f:
            f.write(str(valor))
        return True
    except OSError:
        return False


def _primeiro(opcoes, disponiveis):
    for o in opcoes:
        if o in disponiveis:
            return o
    return None


# ══════════════════════════════════════════════════════════
# CPU
# ══════════════════════════════════════════════════════════

def politicas():
    return sorted(glob.glob(f'{SYS}/devices/system/cpu/cpufreq/policy*'))


def _info_politica(p):
    govs = _ler(p + '/scaling_available_governors').split()
    epps = _ler(p + '/energy_performance_available_preferences').split()
    # intel_pstate ativo / amd-pstate-epp: só 'performance' e 'powersave',
    # e ali 'powersave' é dinâmico. Nos outros drivers 'powersave' TRAVA
    # a CPU na frequência mínima e nunca é usado.
    pstate = bool(epps) and set(govs) <= {'performance', 'powersave'}
    return govs, epps, pstate


def alvo_cpu(p, alta):
    """(governor, epp) desejados para a política; None = não mexer."""
    govs, epps, pstate = _info_politica(p)
    if pstate:
        gov = _primeiro(['powersave'], govs)
        epp = _primeiro(['performance'] if alta else
                        ['balance_power', 'power', 'balance_performance'],
                        epps)
    else:
        gov = _primeiro(['performance', 'schedutil', 'ondemand'] if alta
                        else ['schedutil', 'ondemand', 'conservative'], govs)
        epp = None
    return gov, epp


def aplicar_cpu(alta):
    for p in politicas():
        gov, epp = alvo_cpu(p, alta)
        if gov:
            _escrever(p + '/scaling_governor', gov)
        if epp:
            _escrever(p + '/energy_performance_preference', epp)
    perfil = f'{SYS}/firmware/acpi/platform_profile'
    disp = _ler(perfil + '_choices').split()
    if disp:
        v = _primeiro(['performance', 'balanced-performance', 'balanced']
                      if alta else ['balanced', 'low-power'], disp)
        if v:
            _escrever(perfil, v)


def guardar_originais():
    o = {}
    for p in politicas():
        for nome in ('scaling_governor', 'energy_performance_preference'):
            v = _ler(f'{p}/{nome}')
            if v:
                o[f'{p}/{nome}'] = v
    perfil = f'{SYS}/firmware/acpi/platform_profile'
    if _ler(perfil):
        o[perfil] = _ler(perfil)
    return o


def cpu_modelo():
    for linha in _ler(f'{PROC}/cpuinfo').splitlines():
        if linha.lower().startswith(('model name', 'hardware')):
            return linha.split(':', 1)[1].strip()
    return os.uname().machine


class Carga:
    """Uso de CPU entre duas leituras de /proc/stat."""

    def __init__(self):
        self.ant = {}

    def medir(self):
        total = nucleo = 0.0
        for linha in _ler(f'{PROC}/stat').splitlines():
            if not linha.startswith('cpu'):
                break
            nome, *v = linha.split()
            v = [int(x) for x in v[:8]]
            t, ocioso = sum(v), v[3] + v[4]
            ant = self.ant.get(nome)
            self.ant[nome] = (t, ocioso)
            if not ant or t <= ant[0]:
                continue
            uso = 100 * (1 - (ocioso - ant[1]) / (t - ant[0]))
            if nome == 'cpu':
                total = uso
            else:
                nucleo = max(nucleo, uso)
        return max(0.0, total), max(0.0, nucleo)


# ══════════════════════════════════════════════════════════
# PLACA DE VÍDEO (só leitura)
# ══════════════════════════════════════════════════════════

def gpus():
    lista = []
    for c in sorted(glob.glob(f'{SYS}/class/drm/card[0-9]*/device/'
                              'gpu_busy_percent')):        # AMD
        d = os.path.dirname(c)
        watts = None
        for w in glob.glob(d + '/hwmon/hwmon*/power1_average') + \
                glob.glob(d + '/hwmon/hwmon*/power1_input'):
            v = _ler(w)
            if v.isdigit():
                watts = int(v) / 1e6
                break
        v = _ler(c)
        lista.append({'nome': 'AMD', 'uso': int(v) if v.isdigit() else None,
                      'watts': watts})
    if shutil.which('nvidia-smi'):
        try:
            r = subprocess.run(
                ['nvidia-smi', '--query-gpu=name,utilization.gpu,power.draw',
                 '--format=csv,noheader,nounits'],
                capture_output=True, text=True, timeout=15)
            for linha in r.stdout.splitlines() if r.returncode == 0 else []:
                nome, uso, watts = [x.strip() for x in linha.split(',')][-3:]

                def num(x):
                    try:
                        return float(x)
                    except ValueError:
                        return None
                lista.append({'nome': nome, 'uso': num(uso),
                              'watts': num(watts)})
        except Exception as e:
            logger.error(f'nvidia-smi: {e}')
    return lista


# ══════════════════════════════════════════════════════════
# CONFIGURAÇÃO DO TLP
# ══════════════════════════════════════════════════════════

def dispositivos_protegidos():
    """Endereços PCI que o TLP não pode pôr para dormir: armazenamento,
    rede, vídeo, USB e Wi-Fi."""
    achados = []
    for d in sorted(glob.glob(f'{SYS}/bus/pci/devices/*')):
        classe = _ler(d + '/class')[2:4]
        if classe in ('01', '02', '03', '0c', '0d', '12'):
            achados.append(os.path.basename(d).split(':', 1)[1])
    return achados


def gerar_conf():
    govs, epps = [], []
    pols = politicas()
    if pols:
        govs, epps, _ = _info_politica(pols[0])
    linhas = ['# Gerado pelo RRFS - nao edite (desative na tela Energia)',
              'TLP_ENABLE=1', 'TLP_DEFAULT_MODE=AC',
              'TLP_PERSISTENT_DEFAULT=1']
    iguais = {
        # rede: nunca economizar
        'WIFI_PWR': 'off',
        'PCIE_ASPM': 'default',
        # disco: nunca desligar nem reduzir o enlace
        'DISK_APM_LEVEL': '"254 254"',
        'SATA_LINKPWR': 'max_performance',
        'AHCI_RUNTIME_PM': 'on',
        'RUNTIME_PM': 'auto',
        'SOUND_POWER_SAVE': '1',
        'CPU_BOOST': '1',
    }
    if pols:
        gov, epp = alvo_cpu(pols[0], False)
        if gov:
            iguais['CPU_SCALING_GOVERNOR'] = gov
        if epp:
            iguais['CPU_ENERGY_PERF_POLICY'] = epp
    for chave, valor in iguais.items():       # igual na tomada e na bateria
        linhas += [f'{chave}_ON_AC={valor}', f'{chave}_ON_BAT={valor}']
    linhas += ['WOL_DISABLE=N', 'USB_AUTOSUSPEND=0', 'NMI_WATCHDOG=0',
               'RESTORE_DEVICE_STATE_ON_STARTUP=0',
               f'RUNTIME_PM_DENYLIST="{" ".join(dispositivos_protegidos())}"']
    # tlp-rdw: não ligar/desligar rádio nenhum
    for quando in ('STARTUP', 'SHUTDOWN', 'LAN_CONNECT', 'WIFI_CONNECT',
                   'WWAN_CONNECT', 'LAN_DISCONNECT', 'WIFI_DISCONNECT',
                   'WWAN_DISCONNECT', 'DOCK', 'UNDOCK', 'BAT_NOT_IN_USE'):
        linhas.append(f'DEVICES_TO_DISABLE_ON_{quando}=""')
        linhas.append(f'DEVICES_TO_ENABLE_ON_{quando}=""')
    return '\n'.join(linhas) + '\n'


def tampas():
    return glob.glob(f'{PROC}/acpi/button/lid/*/state')


def e_notebook():
    return (bool(tampas()) or
            _ler(f'{SYS}/class/dmi/id/chassis_type') in GABINETE_NOTEBOOK)


def bloquear_suspensao():
    """Pode ser chamada várias vezes: só mexe no que estiver diferente."""
    if not suspensao_bloqueada():
        executar_comando('systemctl mask ' + ' '.join(SEM_SUSPENSAO),
                         timeout=30)
    conf = ('# Gerado pelo RRFS: servidor nunca suspende\n[Login]\n'
            'HandleLidSwitch=ignore\n'
            'HandleLidSwitchExternalPower=ignore\n'
            'HandleLidSwitchDocked=ignore\n'
            'HandleSuspendKey=ignore\nHandleHibernateKey=ignore\n'
            'IdleAction=ignore\n')
    if _ler(LOGIND_CONF) == conf.strip():
        return
    os.makedirs(os.path.dirname(LOGIND_CONF), exist_ok=True)
    with open(LOGIND_CONF, 'w') as f:
        f.write(conf)
    if os.path.exists(LOGIND_ANTIGO):
        os.remove(LOGIND_ANTIGO)
    # relê a configuração sem reiniciar (não derruba as sessões)
    executar_comando('systemctl kill -s HUP systemd-logind', timeout=20)


def suspensao_bloqueada():
    r = executar_comando('systemctl is-enabled suspend.target 2>/dev/null',
                         timeout=10)
    return r.get('saida', '').startswith('masked')


def rede():
    """(tem rota padrão?, gateway responde?)"""
    r = executar_comando('ip route show default', timeout=10)
    partes = r.get('saida', '').split()
    if 'via' not in partes:
        return bool(partes), None
    gw = partes[partes.index('via') + 1]
    ok = executar_comando(f'ping -c 2 -W 2 {gw}', timeout=10)['sucesso']
    return True, ok


def rede_piorou(antes, depois):
    return (antes[0] and not depois[0]) or (antes[1] is True
                                            and depois[1] is False)


# ══════════════════════════════════════════════════════════
# GERENCIADOR
# ══════════════════════════════════════════════════════════

class Energia:

    def __init__(self, base_dir):
        self._cfg = os.path.join(base_dir, 'dados', 'energia.json')
        os.makedirs(os.path.dirname(self._cfg), exist_ok=True)
        try:
            with open(self._cfg, encoding='utf-8') as f:
                self.cfg = json.load(f)
        except (OSError, ValueError):
            self.cfg = {'ativo': False, 'originais': {}}
        self._lock = threading.Lock()
        self._parar = None
        self._modo = 'desligado'
        self._motivo = ''
        self._aviso = ''
        self._uso = 0
        self._gpus = []
        self._versao = None

    def _salvar(self):
        tmp = self._cfg + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(self.cfg, f, indent=2)
        os.replace(tmp, self._cfg)

    # ── ativar / desativar ────────────────────────────────

    def definir(self, ativo):
        if not self._lock.acquire(blocking=False):
            return {'sucesso': False,
                    'erro': 'Ainda aplicando a configuração anterior.'}
        try:
            return self._ativar() if ativo else self._desativar()
        except Exception as e:
            logger.error(f'energia definir: {e}')
            return {'sucesso': False, 'erro': str(e)}
        finally:
            self._lock.release()

    def _gravar_conf(self):
        os.makedirs(os.path.dirname(TLP_CONF), exist_ok=True)
        with open(TLP_CONF, 'w') as f:
            f.write(gerar_conf())

    def _ativar(self):
        antes = rede()
        if not self.cfg.get('ativo'):
            self.cfg['originais'] = guardar_originais()
        # antes de instalar: o pacote liga o TLP sozinho
        self._gravar_conf()
        if not shutil.which('tlp'):
            r = executar_comando(f'{APT} install -y tlp tlp-rdw', timeout=600)
            if not r['sucesso']:
                executar_comando(f'{APT} update', timeout=600)
                r = executar_comando(f'{APT} install -y tlp tlp-rdw',
                                     timeout=600)
            if not r['sucesso']:
                os.remove(TLP_CONF)
                return {'sucesso': False, 'erro': 'Falha ao instalar o TLP: '
                        + (r.get('erro') or '')[-200:]}
        bloquear_suspensao()
        executar_comando('systemctl enable tlp', timeout=30)
        executar_comando('systemctl restart tlp', timeout=90)
        executar_comando('tlp start', timeout=90)
        time.sleep(8)
        if rede_piorou(antes, rede()):
            time.sleep(15)
            if rede_piorou(antes, rede()):
                self._desativar()
                return {'sucesso': False,
                        'erro': ('A rede parou de responder com a economia '
                                 'de energia. Desfiz tudo.')}
        self.cfg['ativo'] = True
        self._salvar()
        self._ligar_vigia()
        return {'sucesso': True,
                'mensagem': 'Economia de energia ativada.'}

    def _desativar(self):
        self._desligar_vigia()
        self.cfg['ativo'] = False
        self._salvar()
        if os.path.exists(TLP_CONF):
            os.remove(TLP_CONF)
        executar_comando('systemctl disable --now tlp', timeout=60)
        for caminho, valor in self.cfg.get('originais', {}).items():
            _escrever(caminho, valor)
        self._modo, self._motivo, self._gpus = 'desligado', '', []
        return {'sucesso': True,
                'mensagem': ('Economia de energia desativada. A suspensão '
                             'continua bloqueada.')}

    # ── vigia de carga ────────────────────────────────────

    def iniciar(self):
        """Chamado na partida do servidor."""
        self.proteger_suspensao()
        if not self.cfg.get('ativo'):
            return
        try:
            self._gravar_conf()
        except Exception as e:
            logger.error(f'energia iniciar: {e}')
        self._ligar_vigia()

    def proteger_suspensao(self):
        try:
            bloquear_suspensao()
        except Exception as e:
            logger.error(f'bloquear suspensão: {e}')

    def _ligar_vigia(self):
        self._desligar_vigia()
        self._parar = threading.Event()
        threading.Thread(target=self._vigiar, args=(self._parar,),
                         daemon=True, name='RRFS-Energia').start()

    def _desligar_vigia(self):
        if self._parar:
            self._parar.set()
            self._parar = None
            time.sleep(0.2)

    def _vigiar(self, parar):
        carga = Carga()
        carga.medir()
        alta_ate, n = 0.0, 0
        self._modo, self._motivo = 'economia', 'servidor ocioso'
        aplicar_cpu(False)
        while not parar.wait(INTERVALO):
            try:
                total, nucleo = carga.medir()
                if n % 2 == 0:
                    self._gpus = gpus()
                n += 1
                self._uso = total
                motivo = ''
                if total >= CPU_TOTAL or nucleo >= CPU_NUCLEO:
                    motivo = 'CPU em uso'
                elif any((g.get('uso') or 0) >= GPU_USO for g in self._gpus):
                    motivo = 'placa de vídeo em uso'
                agora = time.monotonic()
                if motivo:
                    alta_ate = agora + VOLTA_APOS
                    self._motivo = motivo
                elif agora >= alta_ate:
                    self._motivo = 'servidor ocioso'
                else:
                    self._motivo = 'aguardando um pouco antes de economizar'
                alta = agora < alta_ate
                self._modo = 'alta' if alta else 'economia'
                if not parar.is_set():
                    aplicar_cpu(alta)     # repõe se o TLP reaplicar
            except Exception as e:
                logger.error(f'energia vigia: {e}')

    # ── status (valores arredondados: só muda quando importa) ──

    def obter_status(self):
        ativo = bool(self.cfg.get('ativo'))
        pols = politicas()
        p = pols[0] if pols else None
        instalado = bool(shutil.which('tlp'))
        if instalado and not self._versao:
            r = executar_comando('tlp-stat -s 2>/dev/null', timeout=30)
            for linha in r.get('saida', '').splitlines():
                if linha.startswith('--- TLP'):
                    self._versao = linha.split()[2]
        freq = [int(v) for v in (_ler(x + '/scaling_cur_freq')
                                 for x in pols) if v.isdigit()]
        tlp_on = instalado and executar_comando(
            'systemctl is-enabled tlp 2>/dev/null',
            timeout=10).get('saida') == 'enabled'

        def arred(v, passo):
            return None if v is None else int(round(v / passo) * passo)
        return {
            'ativo': ativo,
            'instalado': instalado,
            'versao_tlp': self._versao or '',
            'tlp_ligado': tlp_on,
            'modo': self._modo if ativo else 'desligado',
            'motivo': self._motivo if ativo else '',
            'cpu': cpu_modelo(),
            'nucleos': os.cpu_count() or 1,
            'uso_cpu': arred(self._uso, 10) if ativo else None,
            'ajustavel': bool(pols),
            'driver': _ler(p + '/scaling_driver') if p else '',
            'governor': _ler(p + '/scaling_governor') if p else '',
            'epp': _ler(p + '/energy_performance_preference') if p else '',
            'freq_mhz': arred(max(freq) / 1000, 200) if freq else None,
            'gpus': [{'nome': g['nome'], 'uso': arred(g['uso'], 10),
                      'watts': arred(g['watts'], 5)} for g in self._gpus],
            'suspensao_bloqueada': suspensao_bloqueada(),
            'notebook': e_notebook(),
            'tampa': ('fechada' if any('closed' in _ler(t) for t in tampas())
                      else 'aberta' if tampas() else ''),
        }
