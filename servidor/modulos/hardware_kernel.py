#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
hardware_kernel.py - RRFS Servidores v4.0
Proteção física: o administrador desliga, PELO KERNEL, as portas/
dispositivos que um invasor com acesso físico usaria.

Opções (todas desligadas por padrão):
  usb_armazenamento  pen drive/HD USB: módulos usb_storage e uas são
                     bloqueados (blacklist + 'install ... /bin/false').
  usb_todos          NENHUM dispositivo USB novo é autorizado (sysfs
                     'authorized'), exceto a lista de permitidos
                     (vid:pid). Adaptadores de REDE USB já conectados
                     entram sozinhos na lista, para não derrubar o acesso.
  teclado            todos os teclados (USB, PS/2, notebook) são
                     "inibidos" no kernel (sysfs 'inhibited').
  mouse              idem para mouses/touchpads.
  video              saídas de vídeo (HDMI/VGA/DP/eDP) são forçadas a
                     'off' no DRM e o backlight vai a 0.
  thunderbolt        driver Thunderbolt/USB4 não carrega (porta de acesso
                     direto à memória).
  firewire           drivers FireWire não carregam (idem).
  serial             sem login pela porta serial, sem shell de depuração e
                     sem teclas SysRq.

A rede NUNCA é bloqueada por este módulo.

Persistência: dados/hardware.json + regras udev (hotplug) + unidade
systemd rrfs-hardware.service (aplica no boot). Com 'usb_todos' também é
gravado um drop-in do GRUB (usbcore.authorized_default=0), que fecha a
janela de boot (vale no próximo reinício; nenhum reboot é forçado).

Uso como script (chamado por udev/systemd, sempre como root):
    python3 hardware_kernel.py --aplicar
    python3 hardware_kernel.py --guard <DEVPATH>      (hotplug USB/input)
"""

import os
import re
import sys
import glob
import json
import logging
import subprocess

logger = logging.getLogger('RRFS.Hardware')

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CFG_PATH = os.path.join(BASE_DIR, 'dados', 'hardware.json')
MODPROBE = '/etc/modprobe.d/rrfs-usb-storage.conf'
UDEV = '/etc/udev/rules.d/99-rrfs-hardware.rules'
UNIDADE = '/etc/systemd/system/rrfs-hardware.service'
GRUB_DROPIN = '/etc/default/grub.d/rrfs-usb.cfg'
SCRIPT = os.path.abspath(__file__)
MODPROBE_PORTAS = '/etc/modprobe.d/rrfs-portas.conf'
SYSRQ = '/etc/sysctl.d/99-rrfs-serial.conf'
GETTY = '/etc/systemd/system/serial-getty@.service'
MODULOS = {'thunderbolt': ('thunderbolt_net', 'thunderbolt'),
           'firewire': ('firewire_net', 'firewire_sbp2', 'firewire_ohci',
                        'firewire_core')}

PADRAO = {'usb_armazenamento': False, 'usb_todos': False,
          'teclado': False, 'mouse': False, 'video': False,
          'thunderbolt': False, 'firewire': False, 'serial': False,
          'usb_permitidos': []}
OPCOES = ('usb_armazenamento', 'usb_todos', 'teclado', 'mouse', 'video',
          'thunderbolt', 'firewire', 'serial')
RE_VIDPID = re.compile(r'^[0-9a-fA-F]{4}:[0-9a-fA-F]{4}$')


# ══════════════════════════════════════════════════════════
# utilitários sysfs
# ══════════════════════════════════════════════════════════

def _ler(caminho, padrao=''):
    try:
        with open(caminho, 'r', errors='replace') as f:
            return f.read().strip()
    except Exception:
        return padrao


def _escrever(caminho, valor):
    try:
        with open(caminho, 'w') as f:
            f.write(str(valor))
        return True
    except Exception:
        return False


def _carregar_cfg():
    try:
        with open(CFG_PATH, 'r', encoding='utf-8') as f:
            cfg = json.load(f)
    except Exception:
        cfg = {}
    for k, v in PADRAO.items():
        cfg.setdefault(k, v if not isinstance(v, list) else list(v))
    return cfg


def _salvar_cfg(cfg):
    os.makedirs(os.path.dirname(CFG_PATH), exist_ok=True)
    tmp = CFG_PATH + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(cfg, f, indent=2)
    os.replace(tmp, CFG_PATH)


def _sh(args, timeout=20):
    try:
        return subprocess.run(args, capture_output=True, text=True,
                              timeout=timeout)
    except Exception as e:
        logger.error(f"hardware _sh {args}: {e}")
        return None


# ══════════════════════════════════════════════════════════
# USB
# ══════════════════════════════════════════════════════════

def _eh_hub_raiz(nome):
    return re.match(r'^usb\d+$', nome) is not None


def _interfaces_usb(dev):
    """Classes de interface de um dispositivo USB (hex)."""
    classes = set()
    for ifc in glob.glob(dev + ':*'):
        classes.add(_ler(ifc + '/bInterfaceClass'))
    return classes


def _tem_interface_de_rede(dev):
    """Dispositivo USB que fornece uma interface de rede?"""
    for net in glob.glob('/sys/class/net/*'):
        real = os.path.realpath(os.path.join(net, 'device'))
        if real.startswith(os.path.realpath(dev) + '/') or \
                real == os.path.realpath(dev):
            return True
    return False


def _classificar_usb(dev):
    if _tem_interface_de_rede(dev):
        return 'rede'
    if _ler(dev + '/bDeviceClass') == '09':
        return 'hub'
    c = _interfaces_usb(dev) or {_ler(dev + '/bDeviceClass')}
    if '08' in c:
        return 'armazenamento'
    if '03' in c:
        return 'hid'
    if 'e0' in c:
        return 'bluetooth/sem fio'
    if '0e' in c:
        return 'camera'
    if '01' in c:
        return 'audio'
    return 'outro'


def listar_usb():
    itens = []
    for dev in sorted(glob.glob('/sys/bus/usb/devices/*')):
        nome = os.path.basename(dev)
        if ':' in nome or _eh_hub_raiz(nome):
            continue
        vid, pid = _ler(dev + '/idVendor'), _ler(dev + '/idProduct')
        if not vid:
            continue
        itens.append({
            'id': nome, 'vidpid': f'{vid}:{pid}'.lower(),
            'nome': _ler(dev + '/product') or 'dispositivo USB',
            'fabricante': _ler(dev + '/manufacturer'),
            'tipo': _classificar_usb(dev),
            'autorizado': _ler(dev + '/authorized') == '1',
        })
    return itens


def _aplicar_usb_todos(cfg, ativo):
    permitidos = {p.lower() for p in cfg.get('usb_permitidos', [])}
    # adaptadores de rede USB atuais nunca são cortados
    for it in listar_usb():
        if it['tipo'] == 'rede' and it['vidpid'] not in permitidos:
            permitidos.add(it['vidpid'])
            cfg['usb_permitidos'].append(it['vidpid'])
    for raiz in glob.glob('/sys/bus/usb/devices/usb*'):
        if _eh_hub_raiz(os.path.basename(raiz)):
            _escrever(raiz + '/authorized_default', 0 if ativo else 1)
    for dev in glob.glob('/sys/bus/usb/devices/*'):
        nome = os.path.basename(dev)
        if ':' in nome or _eh_hub_raiz(nome):
            continue
        vid = _ler(dev + '/idVendor')
        if not vid:
            continue
        vidpid = f"{vid}:{_ler(dev + '/idProduct')}".lower()
        classe = _classificar_usb(dev)
        liberar = (not ativo) or vidpid in permitidos or classe == 'hub'
        _escrever(dev + '/authorized', 1 if liberar else 0)


def _aplicar_usb_armazenamento(ativo):
    conteudo = ('# RRFS: armazenamento USB bloqueado\n'
                + ''.join(f'blacklist {m}\ninstall {m} /bin/false\n'
                          for m in ('usb_storage', 'uas')))
    if ativo:
        if _ler(MODPROBE) != conteudo.strip():       # idempotente
            with open(MODPROBE, 'w') as f:
                f.write(conteudo)
        for m in ('uas', 'usb_storage'):
            if os.path.isdir(f'/sys/module/{m}'):    # só se estiver carregado
                _sh(['modprobe', '-r', m])
    elif os.path.exists(MODPROBE):
        os.remove(MODPROBE)


# ══════════════════════════════════════════════════════════
# ENTRADA (teclado / mouse)
# ══════════════════════════════════════════════════════════

def listar_entradas():
    """Lê /proc/bus/input/devices. tipo: teclado | mouse."""
    itens = []
    bloco = {}

    def fechar():
        if not bloco.get('sysfs'):
            return
        h = bloco.get('handlers', '')
        ev = int(bloco.get('ev', '0') or '0', 16)
        tipo = None
        if 'mouse' in h:
            tipo = 'mouse'
        elif 'kbd' in h and ev & (1 << 17):      # EV_LED => teclado real
            tipo = 'teclado'
        if tipo:
            caminho = '/sys' + bloco['sysfs']
            via = ('usb' if '/usb' in caminho else
                   'bluetooth' if 'bluetooth' in caminho.lower() else
                   'i2c' if '/i2c' in caminho else 'interno/PS2')
            itens.append({
                'nome': bloco.get('nome', '?'), 'tipo': tipo, 'via': via,
                'caminho': caminho,
                'bloqueado': _ler(caminho + '/inhibited') == '1',
            })

    try:
        with open('/proc/bus/input/devices', errors='replace') as f:
            for ln in f:
                ln = ln.rstrip('\n')
                if not ln.strip():
                    fechar()
                    bloco = {}
                elif ln.startswith('N: Name='):
                    bloco['nome'] = ln.split('=', 1)[1].strip('"')
                elif ln.startswith('S: Sysfs='):
                    bloco['sysfs'] = ln.split('=', 1)[1]
                elif ln.startswith('H: Handlers='):
                    bloco['handlers'] = ln.split('=', 1)[1]
                elif ln.startswith('B: EV='):
                    bloco['ev'] = ln.split('=', 1)[1]
        fechar()
    except Exception as e:
        logger.error(f"listar_entradas: {e}")
    return itens


def _aplicar_entradas(cfg):
    for it in listar_entradas():
        alvo = '1' if cfg.get(it['tipo']) else '0'
        if _ler(it['caminho'] + '/inhibited') != alvo:
            _escrever(it['caminho'] + '/inhibited', alvo)


# ══════════════════════════════════════════════════════════
# VÍDEO
# ══════════════════════════════════════════════════════════

def listar_video():
    itens = []
    for st in sorted(glob.glob('/sys/class/drm/card*-*/status')):
        nome = os.path.basename(os.path.dirname(st)).split('-', 1)[1]
        d = os.path.dirname(st)
        itens.append({
            'conector': nome,
            'conectado': _ler(d + '/status') == 'connected',
            'forcado_off': _ler(d + '/enabled') == 'disabled'
            and _ler(d + '/status') == 'disconnected',
        })
    return itens


def _aplicar_video(ativo):
    for st in glob.glob('/sys/class/drm/card*-*/status'):
        atual = _ler(st)
        if ativo and atual != 'disconnected':
            _escrever(st, 'off')
        elif not ativo and atual == 'disconnected':
            _escrever(st, 'detect')
    for bl in glob.glob('/sys/class/backlight/*'):
        guardado = os.path.join(os.path.dirname(CFG_PATH),
                                'backlight_' + os.path.basename(bl))
        if ativo:
            if not os.path.exists(guardado):
                _escrever(guardado, _ler(bl + '/brightness', '1'))
            _escrever(bl + '/brightness', 0)
        elif os.path.exists(guardado):
            _escrever(bl + '/brightness', _ler(guardado, '1'))
            os.remove(guardado)
    # apaga o console (setterm só enxerga o tty atual: usa o kernel)
    _escrever('/sys/module/kernel/parameters/consoleblank',
              1 if ativo else 0)


# ══════════════════════════════════════════════════════════
# THUNDERBOLT / FIREWIRE / SERIAL
# ══════════════════════════════════════════════════════════

def _modulos_bloqueados(cfg):
    return [m for k, mods in MODULOS.items() if cfg.get(k) for m in mods]


def _aplicar_portas(cfg):
    mods = _modulos_bloqueados(cfg)
    if mods:
        conteudo = ('# RRFS: Thunderbolt/FireWire bloqueados\n'
                    + ''.join(f'blacklist {m}\ninstall {m} /bin/false\n'
                              for m in mods))
        if _ler(MODPROBE_PORTAS) != conteudo.strip():
            with open(MODPROBE_PORTAS, 'w') as f:
                f.write(conteudo)
        for m in mods:
            if os.path.isdir(f'/sys/module/{m}'):
                _sh(['modprobe', '-r', m])
    elif os.path.exists(MODPROBE_PORTAS):
        os.remove(MODPROBE_PORTAS)


def _aplicar_serial(ativo):
    if ativo:
        if not os.path.islink(GETTY):
            _sh(['systemctl', 'mask', 'serial-getty@.service',
                 'debug-shell.service'])
            _sh(['systemctl', 'stop', 'serial-getty@*.service',
                 'debug-shell.service'])
        if not os.path.exists(SYSRQ):
            with open(SYSRQ, 'w') as f:
                f.write('kernel.sysrq=0\n')
        _escrever('/proc/sys/kernel/sysrq', 0)
    elif os.path.exists(SYSRQ):      # só desfaz o que o RRFS fez
        os.remove(SYSRQ)
        _sh(['systemctl', 'unmask', 'serial-getty@.service',
             'debug-shell.service'])
        _sh(['systemctl', 'daemon-reload'])
        _escrever('/proc/sys/kernel/sysrq', 438)      # padrão do Debian


def thunderbolt_conectados():
    """Aparelhos ligados à porta (o próprio controlador é 'N-0')."""
    return [os.path.basename(d)
            for d in glob.glob('/sys/bus/thunderbolt/devices/*')
            if re.match(r'^\d+-[1-9a-f][0-9a-f]*$', os.path.basename(d))]


def _rede_por_firewire():
    return any(os.path.basename(os.path.realpath(n + '/device/driver'))
               == 'firewire_net' or '/fw' in os.path.realpath(n + '/device')
               for n in glob.glob('/sys/class/net/*'))


def estado_portas():
    dom = sorted(glob.glob('/sys/bus/thunderbolt/devices/domain*'))
    firewire = any(_ler(d + '/class').startswith('0x0c00')
                   for d in glob.glob('/sys/bus/pci/devices/*'))
    seriais = [os.path.basename(p)
               for p in sorted(glob.glob('/sys/class/tty/ttyS*'))
               if _ler(p + '/type', '0') != '0']      # 0 = não existe
    return {
        'thunderbolt': bool(dom),
        'thunderbolt_seguranca': _ler(dom[0] + '/security') if dom else '',
        'firewire': firewire,
        'serial': seriais,
        'iommu': bool(glob.glob('/sys/class/iommu/*')),
    }


# ══════════════════════════════════════════════════════════
# PERSISTÊNCIA (udev, systemd, grub)
# ══════════════════════════════════════════════════════════

def parametros_boot(cfg):
    """Fecha a janela de boot, antes de o sistema iniciar."""
    p = []
    if cfg.get('usb_todos'):
        p.append('usbcore.authorized_default=0')
    mods = _modulos_bloqueados(cfg)
    if mods:
        p.append('module_blacklist=' + ','.join(mods))
    return ' '.join(p)


def _instalar_persistencia(cfg):
    py = sys.executable or '/usr/bin/python3'
    ativo = any(cfg.get(o) for o in OPCOES)
    if not ativo:
        for p in (UDEV, UNIDADE, GRUB_DROPIN):
            if os.path.exists(p):
                os.remove(p)
        _sh(['udevadm', 'control', '--reload-rules'])
        _sh(['systemctl', 'disable', 'rrfs-hardware.service'])
        _sh(['systemctl', 'daemon-reload'])
        if os.path.isdir('/etc/default/grub.d'):
            _sh(['update-grub'], timeout=120)
        return
    regras = ['# RRFS - proteção física (gerado automaticamente)']
    if cfg.get('usb_todos') or cfg.get('usb_armazenamento'):
        regras.append(
            'ACTION=="add", SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", '
            f'RUN+="{py} {SCRIPT} --guard %p"')
    if cfg.get('teclado') or cfg.get('mouse'):
        regras.append(
            'ACTION=="add", SUBSYSTEM=="input", KERNEL=="input*", '
            f'RUN+="{py} {SCRIPT} --guard %p"')
    if cfg.get('video'):
        regras.append(
            'ACTION=="change", SUBSYSTEM=="drm", '
            f'RUN+="{py} {SCRIPT} --aplicar"')
    with open(UDEV, 'w') as f:
        f.write('\n'.join(regras) + '\n')
    with open(UNIDADE, 'w') as f:
        f.write('[Unit]\nDescription=RRFS - protecao fisica (kernel)\n'
                'After=systemd-udev-settle.service local-fs.target\n'
                'Before=getty.target\n\n[Service]\nType=oneshot\n'
                f'ExecStart={py} {SCRIPT} --aplicar\n'
                'RemainAfterExit=yes\n\n[Install]\n'
                'WantedBy=multi-user.target\n')
    _sh(['udevadm', 'control', '--reload-rules'])
    _sh(['systemctl', 'daemon-reload'])
    _sh(['systemctl', 'enable', 'rrfs-hardware.service'])
    # fecha a janela de boot para USB (vale no próximo reinício)
    if os.path.isdir('/etc/default/grub.d') or os.path.exists(
            '/etc/default/grub'):
        os.makedirs('/etc/default/grub.d', exist_ok=True)
        params = parametros_boot(cfg)
        if params:
            with open(GRUB_DROPIN, 'w') as f:
                f.write('GRUB_CMDLINE_LINUX_DEFAULT='
                        f'"$GRUB_CMDLINE_LINUX_DEFAULT {params}"\n')
        elif os.path.exists(GRUB_DROPIN):
            os.remove(GRUB_DROPIN)
        if shutil_which('update-grub'):
            _sh(['update-grub'], timeout=120)


def shutil_which(nome):
    import shutil
    return shutil.which(nome)


# ══════════════════════════════════════════════════════════
# API
# ══════════════════════════════════════════════════════════

def aplicar(cfg=None):
    cfg = cfg or _carregar_cfg()
    _aplicar_usb_armazenamento(cfg['usb_armazenamento'])
    _aplicar_usb_todos(cfg, cfg['usb_todos'])
    _aplicar_entradas(cfg)
    _aplicar_video(cfg['video'])
    _aplicar_portas(cfg)
    _aplicar_serial(cfg['serial'])
    return cfg


def guard(devpath):
    """Chamado pelo udev em cada dispositivo novo."""
    cfg = _carregar_cfg()
    caminho = '/sys' + devpath
    if '/input/' in devpath or os.path.basename(devpath).startswith(
            'input'):
        _aplicar_entradas(cfg)
        return
    if not cfg.get('usb_todos'):
        return
    vid = _ler(caminho + '/idVendor')
    if not vid:
        return
    vidpid = f"{vid}:{_ler(caminho + '/idProduct')}".lower()
    liberar = (vidpid in {p.lower() for p in cfg['usb_permitidos']}
               or _ler(caminho + '/bDeviceClass') == '09')
    _escrever(caminho + '/authorized', 1 if liberar else 0)


class HardwareManager:

    def obter_status(self):
        cfg = _carregar_cfg()
        return {
            'opcoes': {o: bool(cfg.get(o)) for o in OPCOES},
            'usb_permitidos': cfg.get('usb_permitidos', []),
            'usb': listar_usb(),
            'entradas': [{k: v for k, v in e.items() if k != 'caminho'}
                         for e in listar_entradas()],
            'video': listar_video(),
            'portas': estado_portas(),
        }

    def definir(self, opcao, ativo):
        if opcao not in OPCOES:
            return {'sucesso': False, 'erro': 'Opção inválida'}
        cfg = _carregar_cfg()
        if ativo and opcao == 'thunderbolt' and thunderbolt_conectados():
            return {'sucesso': False,
                    'erro': ('Há um aparelho Thunderbolt conectado (pode ser '
                             'a rede). Desconecte antes de bloquear.')}
        if ativo and opcao == 'firewire' and _rede_por_firewire():
            return {'sucesso': False,
                    'erro': 'A rede usa FireWire. Não é possível bloquear.'}
        cfg[opcao] = bool(ativo)
        try:
            aplicar(cfg)
            from modulos import boot_hash
            with boot_hash.autorizada():
                _instalar_persistencia(cfg)
            _salvar_cfg(cfg)
        except Exception as e:
            logger.error(f"hardware definir: {e}")
            return {'sucesso': False, 'erro': str(e)}
        aviso = ''
        if opcao == 'usb_todos' and ativo:
            aviso = (' Adaptadores de rede USB já conectados foram '
                     'mantidos. A trava de boot vale no próximo reinício.')
        return {'sucesso': True,
                'mensagem': f"{opcao.replace('_', ' ')} "
                            f"{'BLOQUEADO' if ativo else 'liberado'}."
                            + aviso}

    def permitir_usb(self, vidpid, permitir=True):
        vidpid = (vidpid or '').lower()
        if not RE_VIDPID.match(vidpid):
            return {'sucesso': False, 'erro': 'Use o formato vid:pid'}
        cfg = _carregar_cfg()
        lista = [p for p in cfg['usb_permitidos'] if p.lower() != vidpid]
        if permitir:
            lista.append(vidpid)
        cfg['usb_permitidos'] = lista
        _salvar_cfg(cfg)
        aplicar(cfg)
        return {'sucesso': True, 'mensagem': 'Lista atualizada'}

    def reaplicar(self):
        """Chamado periodicamente: corrige desvios (hotplug perdido)."""
        cfg = _carregar_cfg()
        if any(cfg.get(o) for o in OPCOES):
            aplicar(cfg)


if __name__ == '__main__':
    if os.geteuid() != 0:
        sys.exit('Execute como root')
    if '--aplicar' in sys.argv:
        aplicar()
    elif '--guard' in sys.argv:
        i = sys.argv.index('--guard')
        if i + 1 < len(sys.argv):
            guard(sys.argv[i + 1])
    else:
        print(json.dumps(HardwareManager().obter_status(), indent=2))
