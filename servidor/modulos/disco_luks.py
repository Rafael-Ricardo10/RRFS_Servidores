#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
disco_luks.py - RRFS Servidores v4.4
Segurança do disco: senha LUKS, DESBLOQUEIO AUTOMÁTICO atrelado ao
hardware (sem TPM), modo "mudança de hardware" e proteção do GRUB.

v4.4 - LVM sobre LUKS (instalação padrão "LVM criptografado" do Debian):
  /boot fica fora (sem criptografia) e uma única partição LUKS contém o
  LVM, onde ficam "/" e swap. A detecção agora DESCE a pilha do
  dispositivo (raiz -> LVM -> dm-crypt -> partição LUKS) em vez de
  procurar a raiz direto no crypttab. Antes, com LVM, a raiz era
  /dev/mapper/<vg>-root, o nome nunca batia com o crypttab e o painel dizia
  "não está em LUKS" mesmo com o disco criptografado.

COMO FUNCIONA (e por que NÃO é só "comparar um ID")
  Um arquivo que apenas compara o ID do hardware não protege nada: quem
  tem o disco lê /boot e pega a chave. Aqui a chave de desbloqueio é
  DERIVADA do hardware (SHA-512 de sal + IDs da placa/sistema + serial do
  disco + um segredo aleatório gravado na NVRAM UEFI da placa-mãe, que NÃO
  está no disco). Essa chave ocupa um keyslot EXTRA do LUKS; a senha
  original continua funcionando. Se o hardware muda, a derivação dá outra
  chave, o LUKS recusa e o boot cai para o pedido de senha.

SEGURANÇA/LIMITES (leia):
  * Sem TPM não há como provar que o *software* é o mesmo: quem ligar o
    MESMO hardware com um pendrive (boot externo) consegue rodar a mesma
    derivação. Por isso: senha do GRUB (feita aqui), senha da BIOS/UEFI,
    boot por USB desativado e Secure Boot (feitos na BIOS; aqui só
    conferimos/avisamos).
  * Disco roubado SOZINHO: só abre se o atacante descobrir os IDs
    secretos. Com NVRAM UEFI (recomendado) a chave tem 256 bits que não
    estão no disco. Só com IDs DMI a força depende de a placa ter números
    únicos de verdade (avaliamos e recusamos o que for fraco).
  * Modo "mudança de hardware": grava uma chave de migração na imagem
    initramfs (/boot, sem criptografia) até o próximo boot. Durante essa
    janela, quem tiver o disco consegue abri-lo. Depois do primeiro boot
    (ou se o hardware não mudou) o sistema a remove sozinho.

TRAVAS PARA NÃO IMPEDIR O BOOT:
  * a senha original NUNCA é removida; o automático é um slot a mais;
  * o keyscript SEMPRE cai para o pedido de senha se algo falhar;
  * antes de ativar: derivação testada contra o LUKS e o keyscript é
    executado de verdade e comparado; initramfs verificado;
  * qualquer falha depois de tocar em crypttab/initramfs faz ROLLBACK.
"""

import os
import re
import json
import time
import shutil
import hashlib
import logging
import subprocess
import threading
from datetime import datetime

logger = logging.getLogger('RRFS.Luks')

CFG_DIR = '/etc/rrfs-luks'
CRYPTTAB = '/etc/crypttab'
HOOK = '/etc/initramfs-tools/hooks/rrfs-luks'
GRUB_D = '/etc/grub.d/01_rrfs_protecao'
GRUB_CFG = '/boot/grub/grub.cfg'
GRUB_DEFAULT = '/etc/default/grub'
APT_HOOK = '/etc/apt/apt.conf.d/99rrfs-grub'
KERNEL_HOOKS = ('/etc/kernel/postinst.d/zzz-rrfs-grub',
                '/etc/kernel/postrm.d/zzz-rrfs-grub')
FLAG_MIGRACAO_USADA = '/run/rrfs-luks-migracao-usada'
EFI_GUID = '6f8a2c1e-3b4d-4e5f-9a7b-1c2d3e4f5a6b'
EFI_NOME = 'RRFSKey'
SLOT_AUTO = 6
SLOT_MIGRACAO = 7
VERSAO_DERIVACAO = 'RRFS-LUKS-v1'
PBKDF_EXTRA = []        # só os testes alteram (KDF rápido em contêineres)

CAMPOS_DMI = ('product_uuid', 'board_serial', 'product_serial',
              'chassis_serial', 'board_vendor', 'board_name', 'sys_vendor',
              'product_name')
# campos que carregam segredo (únicos por máquina); os demais só descrevem
CAMPOS_SERIAL = ('board_serial', 'product_serial', 'chassis_serial')
PLACEHOLDERS = {
    '', 'none', 'default string', 'to be filled by o.e.m.', 'not specified',
    'system serial number', 'not applicable', 'n/a', 'unknown', 'na', '0',
    '123456789', '0123456789', 'default', 'serial number', 'chassis serial '
    'number', 'base board serial number', 'system manufacturer',
    'system product name', 'type1productconfigid', 'not available',
    '03000200-0400-0500-0006-000700080009',
    '00000000-0000-0000-0000-000000000000',
    'ffffffff-ffff-ffff-ffff-ffffffffffff',
    '12345678-1234-5678-1234-567812345678'}


# ══════════════════════════════════════════════════════════
# SCRIPTS DO INITRAMFS (shell POSIX: dash/busybox)
# ══════════════════════════════════════════════════════════

KEYSCRIPT = r'''#!/bin/sh
# RRFS - keyscript do cryptsetup (initramfs). Imprime a senha do LUKS.
# Tentativa 0: chave derivada do hardware. Tentativa 1: chave de migração
# (só no modo "mudança de hardware"). Depois: pede a senha (askpass).
CFG="${RRFS_CFG:-/etc/rrfs-luks}"
DMI="${RRFS_DMI_DIR:-/sys/class/dmi/id}"
EFI_FILE="${RRFS_EFI_FILE:-/sys/firmware/efi/efivars/RRFSKey-6f8a2c1e-3b4d-4e5f-9a7b-1c2d3e4f5a6b}"
FLAG="${RRFS_FLAG:-/run/rrfs-luks-migracao-usada}"

norm() { head -n 1 | tr 'A-Z' 'a-z' | tr -s ' \t' ' ' | sed -e 's/^ //' -e 's/ $//'; }

disco_serial() {
    if [ -n "$RRFS_DISCO_SERIAL" ]; then echo "$RRFS_DISCO_SERIAL"; return; fi
    dev=$(readlink -f "$CRYPTTAB_SOURCE" 2>/dev/null) || return 1
    n=$(basename "$dev")
    real=$(readlink -f "/sys/class/block/$n" 2>/dev/null)
    [ -f "$real/partition" ] && real=$(dirname "$real")
    disk=$(basename "$real")
    s=$(udevadm info -q property -n "/dev/$disk" 2>/dev/null | sed -n 's/^ID_SERIAL_SHORT=//p' | head -n 1)
    [ -z "$s" ] && s=$(udevadm info -q property -n "/dev/$disk" 2>/dev/null | sed -n 's/^ID_SERIAL=//p' | head -n 1)
    [ -z "$s" ] && s=$(cat "/sys/block/$disk/device/serial" "/sys/block/$disk/serial" 2>/dev/null | head -n 1)
    echo "$s"
}

efi_secret() {
    if [ ! -e "$EFI_FILE" ] && [ -z "$RRFS_EFI_FILE" ] && [ -d /sys/firmware/efi ]; then
        mkdir -p /sys/firmware/efi/efivars
        mount -t efivarfs efivarfs /sys/firmware/efi/efivars 2>/dev/null
    fi
    [ -r "$EFI_FILE" ] || return 1
    tail -c +5 "$EFI_FILE" | od -An -v -tx1 | tr -d ' \n'
}

derivar() {
    salt=$(cat "$CFG/salt") || return 1
    campos=$(cat "$CFG/campos") || return 1
    canon="RRFS-LUKS-v1
salt=$salt"
    for c in $campos; do
        case "$c" in
            dmi.*) v=$(cat "$DMI/${c#dmi.}" 2>/dev/null | norm) ;;
            disco.serial) v=$(disco_serial | norm) ;;
            efi.secret) v=$(efi_secret) || return 1 ;;
            *) return 1 ;;
        esac
        canon="$canon
$c=$v"
    done
    printf '%s' "$canon" | sha512sum | cut -d' ' -f1
}

n="${CRYPTTAB_TRIED:-0}"
if [ "$n" = "0" ]; then
    k=$(derivar 2>/dev/null)
    if [ -n "$k" ]; then printf '%s' "$k"; exit 0; fi
fi
if [ -r "$CFG/migracao.key" ] && [ "$n" -le 1 ]; then
    mkdir -p /run 2>/dev/null
    : > "$FLAG" 2>/dev/null
    cat "$CFG/migracao.key"
    exit 0
fi
if [ -n "$RRFS_TESTE" ]; then exit 1; fi
if [ -x /lib/cryptsetup/askpass ]; then
    exec /lib/cryptsetup/askpass "Senha LUKS (${CRYPTTAB_NAME:-disco}): "
fi
read -r senha
printf '%s' "$senha"
'''

HOOK_TXT = r'''#!/bin/sh
# RRFS - coloca o keyscript e os dados no initramfs
PREREQ="cryptroot"
prereqs() { echo "$PREREQ"; }
case "$1" in prereqs) prereqs; exit 0 ;; esac
. /usr/share/initramfs-tools/hook-functions
mkdir -p "${DESTDIR}/etc/rrfs-luks"
for f in keyscript salt campos migracao.key; do
    [ -f "/etc/rrfs-luks/$f" ] && cp -p "/etc/rrfs-luks/$f" "${DESTDIR}/etc/rrfs-luks/$f"
done
chmod 0755 "${DESTDIR}/etc/rrfs-luks/keyscript" 2>/dev/null
for b in sha512sum od tr cut sed head cat readlink basename dirname tail udevadm; do
    p=$(command -v "$b" 2>/dev/null)
    [ -n "$p" ] && [ -x "$p" ] && copy_exec "$p"
done
manual_add_modules efivarfs 2>/dev/null || true
exit 0
'''

APT_HOOK_TXT = ('DPkg::Post-Invoke { "[ -x {py} ] && {py} {mod} --grub-fix '
                '>/dev/null 2>&1 || true"; };\n')
KERNEL_HOOK_TXT = '''#!/bin/sh
# RRFS: reaplica --unrestricted ao grub.cfg depois de atualizar kernel/grub
{py} {mod} --grub-fix >/dev/null 2>&1 || true
exit 0
'''


# ══════════════════════════════════════════════════════════
# utilidades
# ══════════════════════════════════════════════════════════

def _run(args, entrada=None, timeout=60, env=None):
    """subprocess sem shell. entrada: bytes (senha vai por stdin)."""
    try:
        r = subprocess.run(args, input=entrada, capture_output=True,
                           timeout=timeout, env=env)
        return r.returncode, r.stdout.decode('utf-8', 'replace'), \
            r.stderr.decode('utf-8', 'replace')
    except Exception as e:
        return -1, '', str(e)


def _norm(v):
    """Igual ao 'norm' do shell: 1ª linha, minúsculas ASCII, espaços."""
    v = (v or '').split('\n')[0]
    v = ''.join(chr(ord(c) + 32) if 'A' <= c <= 'Z' else c for c in v)
    return re.sub(r'[ \t]+', ' ', v).strip(' ')


def _ler(caminho):
    try:
        with open(caminho, 'r', errors='replace') as f:
            return f.read()
    except OSError:
        return ''


def _escrever(caminho, texto, modo=0o600):
    tmp = caminho + '.rrfs.tmp'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, modo)
    with os.fdopen(fd, 'w') as f:
        f.write(texto)
    os.replace(tmp, caminho)
    os.chmod(caminho, modo)


def _apagar_seguro(caminho):
    try:
        tam = os.path.getsize(caminho)
        with open(caminho, 'r+b') as f:
            f.write(os.urandom(max(tam, 1)))
            f.flush()
            os.fsync(f.fileno())
        os.remove(caminho)
    except OSError:
        pass


def _caminhos_env():
    return (os.environ.get('RRFS_DMI_DIR', '/sys/class/dmi/id'),
            os.environ.get('RRFS_EFI_FILE',
                           f'/sys/firmware/efi/efivars/{EFI_NOME}-{EFI_GUID}'))


# ══════════════════════════════════════════════════════════
# detecção da pilha de armazenamento (LVM / RAID / LUKS)
# ══════════════════════════════════════════════════════════

def _sys_block():
    return os.environ.get('RRFS_SYS_BLOCK', '/sys/class/block')


def _slaves(sysb, n):
    try:
        return sorted(os.listdir(os.path.join(sysb, n, 'slaves')))
    except OSError:
        return []


def _achar_luks(sysb, n, vistos=None, prof=0):
    """Desce pelas dependências de um dispositivo (LVM, RAID, ...) até o
    mapeamento dm-crypt LUKS. -> (nome_do_mapeamento, '/dev/<pai>') ou
    None. Ex.: dm-1 (LVM raiz) -> dm-0 (sda5_crypt) -> sda5."""
    vistos = set() if vistos is None else vistos
    if n in vistos or prof > 10:
        return None
    vistos.add(n)
    sl = _slaves(sysb, n)
    uuid = _ler(os.path.join(sysb, n, 'dm', 'uuid')).strip().upper()
    if uuid.startswith('CRYPT-LUKS'):
        nome = _ler(os.path.join(sysb, n, 'dm', 'name')).strip()
        if nome and sl:
            return nome, '/dev/' + sl[0]
        return None
    for s in sl:
        r = _achar_luks(sysb, s, vistos, prof + 1)
        if r:
            return r
    return None


def _fonte_raiz():
    """Nome do dispositivo de bloco que contém '/' (ex.: 'dm-1')."""
    rc, out, _ = _run(['findmnt', '-no', 'SOURCE', '/'])
    fonte = out.strip().split('[')[0].strip()      # btrfs: /dev/x[/@]
    if fonte.startswith('/dev/'):
        return os.path.basename(os.path.realpath(fonte))
    try:                                            # plano B: major:minor
        st = os.stat('/').st_dev
        alvo = f'/sys/dev/block/{os.major(st)}:{os.minor(st)}'
        if os.path.exists(alvo):
            return os.path.basename(os.path.realpath(alvo))
    except OSError:
        pass
    return ''


# ══════════════════════════════════════════════════════════
# classe principal
# ══════════════════════════════════════════════════════════

class DiscoLuks:

    def __init__(self, base_dir):
        self.base_dir = base_dir
        self.modulo = os.path.abspath(__file__)
        self._path = os.path.join(base_dir, 'dados', 'luks.json')
        self._lock = threading.Lock()
        self._eventos = []
        self.cfg = self._ler_cfg()

    # ── persistência ──────────────────────────────────────
    def _ler_cfg(self):
        try:
            with open(self._path, 'r', encoding='utf-8') as f:
                cfg = json.load(f)
        except Exception:
            cfg = {}
        cfg.setdefault('ativo', False)
        cfg.setdefault('usar_efi', True)
        cfg.setdefault('incluir_disco', True)
        cfg.setdefault('campos', [])
        cfg.setdefault('id_selado', '')
        cfg.setdefault('selado_em', '')
        cfg.setdefault('migracao', {'ativa': False, 'criada_em': ''})
        cfg.setdefault('boot', {'grub': False, 'bios': False, 'usb': False})
        return cfg

    def _salvar(self):
        try:
            _escrever(self._path, json.dumps(self.cfg, indent=2), 0o600)
        except Exception as e:
            logger.error(f'luks salvar: {e}')

    def _evento(self, msg):
        self._eventos.append(time.strftime('%d/%m %H:%M ') + msg)
        del self._eventos[:-12]
        logger.error(f'LUKS: {msg}')       # vai ao erros.log (auditoria)

    # ── detecção ──────────────────────────────────────────
    def _detectar(self):
        """Acha o LUKS que protege a raiz (/), direto OU por baixo de
        LVM/RAID. Campos: luks, dispositivo (partição LUKS), nome
        (mapeamento dm-crypt), raiz_lvm, crypttab_ok, motivo."""
        det = {'luks': False, 'dispositivo': '', 'nome': '', 'versao': '',
               'raiz_lvm': False, 'crypttab_ok': False, 'motivo': ''}
        n = _fonte_raiz()
        if not n:
            det['motivo'] = 'Não consegui identificar o dispositivo da raiz (/).'
            return det
        sysb = _sys_block()
        det['raiz_lvm'] = _ler(os.path.join(
            sysb, n, 'dm', 'uuid')).strip().upper().startswith('LVM-')
        ach = _achar_luks(sysb, n)
        if not ach:
            det['motivo'] = ('A raiz (/) não está sobre LUKS (nem direto '
                             'nem por baixo de LVM).')
            return det
        nome, dev = ach
        if not os.environ.get('RRFS_SYS_BLOCK'):
            dev = os.path.realpath(dev)
        rc, _, _ = _run(['cryptsetup', 'isLuks', dev])
        if rc != 0:
            det['motivo'] = f'{dev} não é um volume LUKS válido.'
            return det
        det.update(luks=True, dispositivo=dev, nome=nome)
        for ln in _ler(CRYPTTAB).splitlines():
            p = ln.split()
            if len(p) >= 2 and not ln.lstrip().startswith('#') \
                    and p[0] == nome:
                det.update(crypttab_ok=True, crypttab=ln.strip())
                break
        if not det['crypttab_ok']:
            det['motivo'] = (f'O /etc/crypttab não tem o mapeamento '
                             f'"{nome}"; sem ele o desbloqueio automático '
                             'não pode ser instalado.')
        return det

    def _slots_ativos(self, dev):
        rc, out, _ = _run(['cryptsetup', 'luksDump', dev])
        slots, versao = [], ''
        if rc != 0:
            return slots, versao
        m = re.search(r'^Version:\s+(\d)', out, re.M)
        versao = m.group(1) if m else ''
        if versao == '2':
            sec = out.split('Keyslots:')[-1].split('Tokens:')[0]
            slots = [int(x) for x in re.findall(r'^\s*(\d+): luks2', sec,
                                                re.M)]
        else:
            slots = [int(x) for x in re.findall(
                r'^Key Slot (\d): ENABLED', out, re.M)]
        return slots, versao

    @staticmethod
    def _uefi():
        return os.path.isdir('/sys/firmware/efi') or \
            bool(os.environ.get('RRFS_EFI_FILE'))

    # ── hardware / ID digital ─────────────────────────────
    def _disco_serial(self, dev):
        if os.environ.get('RRFS_DISCO_SERIAL') is not None:
            return os.environ['RRFS_DISCO_SERIAL']
        real = os.path.realpath(dev)
        nome = os.path.basename(real)
        sysp = os.path.realpath(f'/sys/class/block/{nome}')
        if os.path.exists(os.path.join(sysp, 'partition')):
            sysp = os.path.dirname(sysp)
        disco = os.path.basename(sysp)
        for chave in ('ID_SERIAL_SHORT', 'ID_SERIAL'):
            rc, out, _ = _run(['udevadm', 'info', '-q', 'property', '-n',
                               f'/dev/{disco}'])
            m = re.search(rf'^{chave}=(.*)$', out, re.M)
            if m and m.group(1).strip():
                return m.group(1).strip()
        for c in (f'/sys/block/{disco}/device/serial',
                  f'/sys/block/{disco}/serial'):
            v = _ler(c).strip()
            if v:
                return v.split('\n')[0]
        return ''

    def _efi_secret(self):
        _, arq = _caminhos_env()
        try:
            with open(arq, 'rb') as f:
                dados = f.read()
            return dados[4:].hex() if len(dados) > 4 else ''
        except OSError:
            return ''

    def _garantir_efi_secret(self):
        """Cria o segredo de 256 bits na NVRAM da placa (uma vez)."""
        if self._efi_secret():
            return True
        _, arq = _caminhos_env()
        try:
            os.makedirs(os.path.dirname(arq), exist_ok=True)
            attrs = (0x07).to_bytes(4, 'little')      # NV | BS | RT
            with open(arq, 'wb') as f:
                f.write(attrs + os.urandom(32))
            return bool(self._efi_secret())
        except OSError as e:
            logger.error(f'efi secret: {e}')
            return False

    def _valor_campo(self, campo, dev):
        dmi, _ = _caminhos_env()
        if campo.startswith('dmi.'):
            return _norm(_ler(os.path.join(dmi, campo[4:])))
        if campo == 'disco.serial':
            return _norm(self._disco_serial(dev))
        if campo == 'efi.secret':
            return self._efi_secret()
        return ''

    def _campos(self, usar_efi, incluir_disco):
        c = ['dmi.' + x for x in CAMPOS_DMI]
        if incluir_disco:
            c.append('disco.serial')
        if usar_efi:
            c.append('efi.secret')
        return c

    @staticmethod
    def _canon(salt, campos, valores):
        linhas = [VERSAO_DERIVACAO, f'salt={salt}']
        linhas += [f'{c}={valores[c]}' for c in campos]
        return '\n'.join(linhas)

    def _chave(self, salt, campos, dev):
        valores = {c: self._valor_campo(c, dev) for c in campos}
        canon = self._canon(salt, campos, valores)
        return hashlib.sha512(canon.encode('utf-8')).hexdigest()

    def avaliar(self, campos, dev):
        """Quanto segredo o hardware realmente oferece (bits estimados)."""
        itens, bits = [], 0
        for c in campos:
            v = self._valor_campo(c, dev)
            valido = bool(v) and v not in PLACEHOLDERS and len(v) >= 4 \
                and len(set(v.replace('-', ''))) > 2
            b = 0
            if c == 'dmi.product_uuid' and valido:
                b = 100
            elif c.startswith('dmi.') and c[4:] in CAMPOS_SERIAL and valido:
                b = min(4 * len(v), 40)
            elif c == 'efi.secret' and len(v) >= 64:
                b = 256
            # disco.serial/vendor/nome: identificam, mas NÃO são segredo
            bits += b
            mascara = ('•' * max(len(v) - 4, 0) + v[-4:]) if v else '—'
            if c == 'efi.secret' and v:
                mascara = '256 bits na NVRAM da placa'
            itens.append({'campo': c, 'valor': mascara, 'valido': valido,
                          'bits': b})
        forca = ('forte' if bits >= 128 else 'media' if bits >= 64
                 else 'fraca')
        return {'itens': itens, 'bits': bits, 'forca': forca}

    def id_digital(self, campos, dev):
        """ID de exibição (estável, sem o sal): XXXX-XXXX-XXXX-XXXX."""
        vals = {c: self._valor_campo(c, dev) for c in campos}
        h = hashlib.sha256(self._canon('', campos, vals).encode()
                           ).hexdigest().upper()
        return '-'.join(h[i:i + 4] for i in range(0, 16, 4))

    # ── LUKS: operações ───────────────────────────────────
    def _testar_senha(self, dev, senha, slot=None):
        args = ['cryptsetup', 'open', '--test-passphrase', '--key-file=-']
        if slot is not None:
            args += ['--key-slot', str(slot)]
        rc, _, _ = _run(args + [dev], senha.encode('utf-8'), timeout=120)
        return rc == 0

    def _add_slot(self, dev, autoriza, nova, slot):
        """autoriza/nova: str. Nova chave via arquivo em tmpfs."""
        tmp = f'/dev/shm/.rrfs-{os.getpid()}-{int(time.time()*1000)}'
        try:
            _escrever(tmp, nova, 0o600)
            rc, _, err = _run(
                ['cryptsetup', 'luksAddKey', '--key-file=-', '--key-slot',
                 str(slot)] + PBKDF_EXTRA + [dev, tmp], autoriza.encode('utf-8'), timeout=300)
            return rc == 0, err.strip()
        finally:
            _apagar_seguro(tmp)

    def _kill_slot(self, dev, autoriza, slot):
        rc, _, err = _run(['cryptsetup', 'luksKillSlot', '--key-file=-',
                           dev, str(slot)], autoriza.encode('utf-8'),
                          timeout=120)
        return rc == 0, err.strip()

    # ── crypttab / initramfs ──────────────────────────────
    @staticmethod
    def _crypttab_novo(texto, nome, caminho_script):
        """Põe keyscript= na linha do mapeamento. Recusa keyscript alheio."""
        saida, achou = [], False
        for ln in texto.split('\n'):
            p = ln.split()
            if p and not ln.lstrip().startswith('#') and p[0] == nome:
                achou = True
                opcoes = p[3].split(',') if len(p) > 3 else []
                if any(o.startswith('keyscript=') and caminho_script not in o
                       for o in opcoes):
                    raise ValueError('O crypttab já usa outro keyscript.')
                opcoes = [o for o in opcoes if not o.startswith('keyscript=')
                          and o != 'none']
                if 'luks' not in opcoes:
                    opcoes.insert(0, 'luks')
                opcoes.append(f'keyscript={caminho_script}')
                ln = '\t'.join([p[0], p[1], 'none', ','.join(opcoes)])
            saida.append(ln)
        if not achou:
            raise ValueError('Mapeamento não encontrado no crypttab.')
        return '\n'.join(saida)

    def _update_initramfs(self):
        rc, _, err = _run(['update-initramfs', '-u', '-k', 'all'],
                          timeout=900)
        return rc == 0, err.strip()

    def _initramfs_ok(self):
        """O initramfs do kernel atual contém o keyscript e os dados?"""
        rel = os.uname().release
        img = f'/boot/initrd.img-{rel}'
        rc, out, _ = _run(['lsinitramfs', img], timeout=120)
        return rc == 0 and 'etc/rrfs-luks/keyscript' in out \
            and 'etc/rrfs-luks/salt' in out

    def _instalar_boot(self, nome, salt, campos):
        os.makedirs(CFG_DIR, mode=0o700, exist_ok=True)
        _escrever(os.path.join(CFG_DIR, 'salt'), salt, 0o600)
        _escrever(os.path.join(CFG_DIR, 'campos'), ' '.join(campos), 0o600)
        _escrever(os.path.join(CFG_DIR, 'keyscript'), KEYSCRIPT, 0o700)
        os.makedirs(os.path.dirname(HOOK), exist_ok=True)
        _escrever(HOOK, HOOK_TXT, 0o755)
        bak = os.path.join(CFG_DIR, 'crypttab.original')
        if not os.path.exists(bak):
            shutil.copyfile(CRYPTTAB, bak)
        novo = self._crypttab_novo(_ler(CRYPTTAB), nome,
                                   os.path.join(CFG_DIR, 'keyscript'))
        _escrever(CRYPTTAB, novo, 0o644)
        ok, err = self._update_initramfs()
        if not ok:
            raise RuntimeError(f'update-initramfs falhou: {err[-200:]}')
        if not self._initramfs_ok():
            raise RuntimeError('O initramfs não recebeu o keyscript.')

    def _remover_boot(self):
        bak = os.path.join(CFG_DIR, 'crypttab.original')
        if os.path.exists(bak):
            shutil.copyfile(bak, CRYPTTAB)
        for c in (HOOK,):
            if os.path.exists(c):
                os.remove(c)
        for f in ('keyscript', 'salt', 'campos', 'migracao.key'):
            p = os.path.join(CFG_DIR, f)
            if os.path.exists(p):
                _apagar_seguro(p)
        self._update_initramfs()

    # ── validações comuns ─────────────────────────────────
    def _pre(self, senha):
        det = self._detectar()
        if not det['luks'] or not det['crypttab_ok']:
            return None, {'sucesso': False, 'erro':
                          det.get('motivo') or 'A raiz (/) deste servidor '
                          'não está em um disco LUKS.'}
        if not senha:
            return None, {'sucesso': False,
                          'erro': 'Informe a senha atual do LUKS.'}
        if not self._testar_senha(det['dispositivo'], senha):
            return None, {'sucesso': False,
                          'erro': 'Senha do LUKS incorreta.'}
        return det, None

    # ── API: selar / atualizar ID ─────────────────────────
    def selar(self, senha, usar_efi=True, incluir_disco=True):
        with self._lock:
            det, erro = self._pre(senha)
            if erro:
                return erro
            dev = det['dispositivo']
            usar_efi = bool(usar_efi) and self._uefi()
            if usar_efi and not self._garantir_efi_secret():
                return {'sucesso': False, 'erro':
                        'Não consegui gravar o segredo na NVRAM UEFI. '
                        'Desmarque "usar NVRAM" (proteção mais fraca) ou '
                        'verifique se o boot é UEFI.'}
            campos = self._campos(usar_efi, bool(incluir_disco))
            av = self.avaliar(campos, dev)
            if av['bits'] < 64:
                return {'sucesso': False, 'erro':
                        'Este hardware não oferece IDs únicos suficientes '
                        f"({av['bits']} bits de segredo). Um atacante "
                        'poderia adivinhá-los. Use boot UEFI com a NVRAM '
                        'ou mantenha a senha manual.'}
            salt = os.urandom(16).hex()
            chave = self._chave(salt, campos, dev)
            slots, _ = self._slots_ativos(dev)
            try:
                if SLOT_AUTO in slots:        # re-selar: libera o slot
                    ok, err = self._kill_slot(dev, senha, SLOT_AUTO)
                    if not ok:
                        return {'sucesso': False, 'erro': f'LUKS: {err}'}
                ok, err = self._add_slot(dev, senha, chave, SLOT_AUTO)
                if not ok:
                    return {'sucesso': False, 'erro': f'LUKS: {err}'}
                if not self._testar_senha(dev, chave, SLOT_AUTO):
                    raise RuntimeError('A chave derivada não abriu o LUKS.')
                self._instalar_boot(det['nome'], salt, campos)
                # executa o keyscript de verdade e compara com o Python
                env = dict(os.environ, CRYPTTAB_TRIED='0',
                           CRYPTTAB_SOURCE=dev, RRFS_TESTE='1',
                           RRFS_CFG=CFG_DIR)
                rc, out, err = _run(['sh', os.path.join(CFG_DIR,
                                                        'keyscript')],
                                    env=env)
                if rc != 0 or out.strip() != chave:
                    raise RuntimeError(
                        'O keyscript gerou uma chave diferente da esperada '
                        '(derivação inconsistente neste hardware).')
            except Exception as e:
                logger.error(f'selar: {e}')
                self._evento(f'Falha ao ativar o desbloqueio automático: {e}')
                try:                            # ROLLBACK
                    self._remover_boot()
                    self._kill_slot(dev, senha, SLOT_AUTO)
                except Exception as e2:
                    logger.error(f'rollback: {e2}')
                self.cfg['ativo'] = False
                self._salvar()
                return {'sucesso': False, 'erro':
                        f'{e} — nada foi alterado no boot (rollback feito).'}
            self.cfg.update(ativo=True, usar_efi=usar_efi,
                            incluir_disco=bool(incluir_disco), campos=campos,
                            id_selado=self.id_digital(campos, dev),
                            selado_em=datetime.now().isoformat(
                                timespec='minutes'))
            self._salvar()
            self._evento('Desbloqueio automático ATIVADO '
                         f"({av['forca']}, ID {self.cfg['id_selado']})")
            return {'sucesso': True, 'mensagem':
                    'Desbloqueio automático ativado. A senha original '
                    'continua valendo e será pedida se o hardware mudar.'}

    def atualizar_id(self, senha):
        return self.selar(senha, self.cfg.get('usar_efi', True),
                          self.cfg.get('incluir_disco', True))

    def desativar(self, senha):
        with self._lock:
            det, erro = self._pre(senha)
            if erro:
                return erro
            dev = det['dispositivo']
            self._remover_boot()
            slots, _ = self._slots_ativos(dev)
            for s in (SLOT_AUTO, SLOT_MIGRACAO):
                if s in slots:
                    self._kill_slot(dev, senha, s)
            self.cfg.update(ativo=False, id_selado='', selado_em='')
            self.cfg['migracao'] = {'ativa': False, 'criada_em': ''}
            self._salvar()
            self._evento('Desbloqueio automático DESATIVADO')
            return {'sucesso': True, 'mensagem':
                    'Desbloqueio automático desativado. O boot voltará a '
                    'pedir a senha.'}

    # ── API: trocar a senha ───────────────────────────────
    def alterar_senha(self, atual, nova):
        with self._lock:
            if not nova or len(nova) < 10:
                return {'sucesso': False,
                        'erro': 'A nova senha precisa ter ao menos 10 '
                                'caracteres.'}
            if nova == atual:
                return {'sucesso': False,
                        'erro': 'A nova senha é igual à atual.'}
            det, erro = self._pre(atual)
            if erro:
                return erro
            dev = det['dispositivo']
            tmp = f'/dev/shm/.rrfs-nova-{os.getpid()}'
            try:
                _escrever(tmp, nova, 0o600)
                rc, _, err = _run(['cryptsetup', 'luksChangeKey',
                                   '--key-file=-'] + PBKDF_EXTRA
                                  + [dev, tmp],
                                  atual.encode('utf-8'), timeout=300)
            finally:
                _apagar_seguro(tmp)
            if rc != 0:
                return {'sucesso': False, 'erro': f'LUKS: {err.strip()}'}
            if not self._testar_senha(dev, nova):
                return {'sucesso': False, 'erro':
                        'Falha ao validar a nova senha (a antiga continua).'}
            self._evento('Senha do LUKS alterada')
            msg = 'Senha do LUKS alterada.'
            if self.cfg.get('ativo'):
                msg += (' O desbloqueio automático usa um slot separado e '
                        'continua funcionando, sem precisar de ajustes.')
            return {'sucesso': True, 'mensagem': msg}

    # ── API: mudança de hardware ──────────────────────────
    def mudanca_hw(self, ativar, senha=''):
        with self._lock:
            if not self.cfg.get('ativo'):
                return {'sucesso': False, 'erro':
                        'Ative primeiro o desbloqueio automático.'}
            det, erro = self._pre(senha)
            if erro:
                return erro
            dev = det['dispositivo']
            if ativar:
                chave = os.urandom(32).hex()
                slots, _ = self._slots_ativos(dev)
                if SLOT_MIGRACAO in slots:
                    self._kill_slot(dev, senha, SLOT_MIGRACAO)
                ok, err = self._add_slot(dev, senha, chave, SLOT_MIGRACAO)
                if not ok:
                    return {'sucesso': False, 'erro': f'LUKS: {err}'}
                _escrever(os.path.join(CFG_DIR, 'migracao.key'), chave,
                          0o600)
                ok, err = self._update_initramfs()
                if not ok or not self._initramfs_ok():
                    self._cancelar_migracao_interno(dev, senha)
                    return {'sucesso': False, 'erro':
                            'Não consegui preparar o initramfs (cancelado).'}
                self.cfg['migracao'] = {
                    'ativa': True,
                    'criada_em': datetime.now().isoformat(timespec='minutes')}
                self._salvar()
                self._evento('MODO MUDANÇA DE HARDWARE ativado')
                return {'sucesso': True, 'mensagem':
                        'Modo mudança de hardware ATIVO. Desligue o '
                        'servidor, troque o hardware e ligue: o primeiro '
                        'boot abre sozinho e o sistema é re-selado para o '
                        'novo hardware. ATENÇÃO: até esse boot, quem tiver '
                        'o disco pode abri-lo.'}
            self._cancelar_migracao_interno(dev, senha)
            return {'sucesso': True, 'mensagem':
                    'Modo mudança de hardware cancelado.'}

    def _chave_automatica(self, dev):
        """Chave derivada com o sal/campos gravados (hardware atual)."""
        salt = _ler(os.path.join(CFG_DIR, 'salt')).strip()
        campos = _ler(os.path.join(CFG_DIR, 'campos')).split()
        return self._chave(salt, campos, dev) if salt and campos else ''

    def _cancelar_migracao_interno(self, dev, autoriza):
        """autoriza: senha OU chave de OUTRO slot (nunca a do slot 7)."""
        slots, _ = self._slots_ativos(dev)
        if SLOT_MIGRACAO in slots:
            ok = bool(autoriza) and self._kill_slot(
                dev, autoriza, SLOT_MIGRACAO)[0]
            if not ok:
                self._evento('Aviso: slot de migração não removido '
                             '(a chave já foi apagada do disco/initramfs)')
        p = os.path.join(CFG_DIR, 'migracao.key')
        if os.path.exists(p):
            _apagar_seguro(p)
        self._update_initramfs()
        self.cfg['migracao'] = {'ativa': False, 'criada_em': ''}
        self._salvar()
        self._evento('Modo mudança de hardware encerrado')

    def pos_boot(self):
        """Chamado na partida do servidor."""
        try:
            if not self.cfg.get('migracao', {}).get('ativa'):
                return
            det = self._detectar()
            if not det['luks']:
                return
            dev = det['dispositivo']
            chave_mig = _ler(os.path.join(CFG_DIR, 'migracao.key')).strip()
            if not chave_mig:
                self.cfg['migracao'] = {'ativa': False, 'criada_em': ''}
                self._salvar()
                return
            if not os.path.exists(FLAG_MIGRACAO_USADA):
                # o hardware antigo abriu sozinho: migração não foi usada
                self._evento('Boot no mesmo hardware: migração cancelada')
                with self._lock:
                    self._cancelar_migracao_interno(
                        dev, self._chave_automatica(dev))
                return
            with self._lock:
                self._concluir_migracao(dev, chave_mig, det)
        except Exception as e:
            logger.error(f'pos_boot: {e}')

    def _concluir_migracao(self, dev, chave_mig, det):
        campos = self.cfg.get('campos') or self._campos(
            self.cfg.get('usar_efi', True) and self._uefi(),
            self.cfg.get('incluir_disco', True))
        if 'efi.secret' in campos:
            if not self._garantir_efi_secret():
                raise RuntimeError('NVRAM UEFI indisponível no novo hardware')
        av = self.avaliar(campos, dev)
        if av['bits'] < 64:
            raise RuntimeError('o novo hardware não tem IDs únicos '
                               'suficientes; mantendo senha manual')
        salt = os.urandom(16).hex()
        chave = self._chave(salt, campos, dev)
        slots, _ = self._slots_ativos(dev)
        if SLOT_AUTO in slots:
            self._kill_slot(dev, chave_mig, SLOT_AUTO)
        ok, err = self._add_slot(dev, chave_mig, chave, SLOT_AUTO)
        if not ok:
            raise RuntimeError(f'LUKS: {err}')
        self._kill_slot(dev, chave, SLOT_MIGRACAO)       # remove a migração
        _escrever(os.path.join(CFG_DIR, 'salt'), salt, 0o600)
        _escrever(os.path.join(CFG_DIR, 'campos'), ' '.join(campos), 0o600)
        _apagar_seguro(os.path.join(CFG_DIR, 'migracao.key'))
        ok, err = self._update_initramfs()
        self.cfg.update(campos=campos, id_selado=self.id_digital(campos, dev),
                        selado_em=datetime.now().isoformat(timespec='minutes'))
        self.cfg['migracao'] = {'ativa': False, 'criada_em': ''}
        self._salvar()
        self._evento('Novo hardware selado automaticamente '
                     f"(ID {self.cfg['id_selado']})")

    # ── proteção do GRUB ──────────────────────────────────
    @staticmethod
    def _grub_corrigir_texto(cfg):
        """Adiciona --unrestricted a todo menuentry/submenu. -> (texto, n)"""
        n = 0
        out = []
        for ln in cfg.split('\n'):
            m = re.match(r"^(\s*(?:menuentry|submenu)\s+'[^']*')(.*)$", ln)
            if m and '--unrestricted' not in ln:
                ln = m.group(1) + ' --unrestricted' + m.group(2)
                n += 1
            out.append(ln)
        return '\n'.join(out), n

    def grub_corrigir(self):
        """Reaplica --unrestricted no grub.cfg (após update-grub)."""
        texto = _ler(GRUB_CFG)
        if 'password_pbkdf2' not in texto:
            return 0
        novo, n = self._grub_corrigir_texto(texto)
        if n:
            _escrever(GRUB_CFG, novo, 0o444)
        return n

    def _grub_protegido(self):
        t = _ler(GRUB_CFG)
        return 'password_pbkdf2' in t and 'set superusers' in t

    def proteger_boot(self, senha_grub):
        with self._lock:
            if not senha_grub or len(senha_grub) < 10:
                return {'sucesso': False, 'erro':
                        'A senha do GRUB precisa ter ao menos 10 caracteres.'}
            if not shutil.which('grub-mkpasswd-pbkdf2'):
                return {'sucesso': False,
                        'erro': 'grub-mkpasswd-pbkdf2 não encontrado '
                                '(este sistema usa GRUB?).'}
            rc, out, err = _run(
                ['grub-mkpasswd-pbkdf2'],
                (senha_grub + '\n' + senha_grub + '\n').encode(), timeout=60)
            m = re.search(r'(grub\.pbkdf2\.sha512\.\S+)', out)
            if rc != 0 or not m:
                return {'sucesso': False, 'erro': 'Falha ao gerar o hash.'}
            try:
                _escrever(GRUB_D, (
                    '#!/bin/sh\ncat <<"EOF"\n'
                    'set superusers="rrfs"\n'
                    f'password_pbkdf2 rrfs {m.group(1)}\nEOF\n'), 0o755)
                gd = _ler(GRUB_DEFAULT)
                if 'GRUB_DISABLE_RECOVERY' in gd:
                    gd = re.sub(r'^#?\s*GRUB_DISABLE_RECOVERY=.*$',
                                'GRUB_DISABLE_RECOVERY="true"', gd,
                                flags=re.M)
                else:
                    gd += '\nGRUB_DISABLE_RECOVERY="true"\n'
                _escrever(GRUB_DEFAULT, gd, 0o644)
                self._instalar_ganchos_grub()
                rc, _, err = _run(['update-grub'], timeout=300)
                if rc != 0:
                    raise RuntimeError(f'update-grub: {err[-200:]}')
                self.grub_corrigir()
                t = _ler(GRUB_CFG)
                entradas = re.findall(r"^\s*menuentry\s+'", t, re.M)
                if not self._grub_protegido() or not entradas or any(
                        '--unrestricted' not in ln for ln in t.split('\n')
                        if re.match(r"^\s*(menuentry|submenu)\s+'", ln)):
                    raise RuntimeError('Não consegui garantir que o boot '
                                       'normal dispensa a senha do GRUB.')
            except Exception as e:
                try:                                    # ROLLBACK
                    if os.path.exists(GRUB_D):
                        os.remove(GRUB_D)
                    _run(['update-grub'], timeout=300)
                except Exception:
                    pass
                self._evento(f'Falha ao proteger o GRUB: {e}')
                return {'sucesso': False, 'erro':
                        f'{e} (nada foi alterado no GRUB).'}
            self.cfg['boot']['grub'] = True
            self._salvar()
            self._evento('Senha do GRUB definida')
            return {'sucesso': True, 'mensagem':
                    'GRUB protegido: o boot normal continua automático, mas '
                    'editar entradas ou abrir a linha de comando exige a '
                    'senha (usuário "rrfs").'}

    def _instalar_ganchos_grub(self):
        py = shutil.which('python3') or '/usr/bin/python3'
        _escrever(APT_HOOK, APT_HOOK_TXT.replace('{py}', py).replace(
            '{mod}', self.modulo), 0o644)
        for h in KERNEL_HOOKS:
            os.makedirs(os.path.dirname(h), exist_ok=True)
            _escrever(h, KERNEL_HOOK_TXT.replace('{py}', py).replace(
                '{mod}', self.modulo), 0o755)

    def confirmar(self, item, valor):
        if item not in ('bios', 'usb'):
            return {'sucesso': False, 'erro': 'Item inválido'}
        self.cfg['boot'][item] = bool(valor)
        self._salvar()
        return {'sucesso': True}

    # ── estado publicado (tópico 'disco') ─────────────────
    def obter_status(self):
        det = self._detectar()
        st = {'luks': det['luks'], 'dispositivo': det.get('dispositivo', ''),
              'raiz_lvm': det['raiz_lvm'], 'luks_nome': det['nome'],
              'crypttab_ok': det['crypttab_ok'], 'motivo': det['motivo'],
              'uefi': self._uefi(), 'ativo': bool(self.cfg.get('ativo')),
              'migracao': bool(self.cfg.get('migracao', {}).get('ativa')),
              'selado_em': self.cfg.get('selado_em', ''),
              'boot': dict(self.cfg.get('boot', {})),
              'eventos': list(self._eventos)}
        st['boot']['grub'] = self._grub_protegido()
        if not det['luks']:
            return st
        dev = det['dispositivo']
        slots, versao = self._slots_ativos(dev)
        st.update(versao=versao, slots=slots,
                  slot_auto_presente=SLOT_AUTO in slots)
        campos = self.cfg.get('campos') or self._campos(
            st['uefi'], True)
        av = self.avaliar(campos, dev)
        st['avaliacao'] = av
        st['id_atual'] = self.id_digital(campos, dev)
        st['id_selado'] = self.cfg.get('id_selado', '')
        st['hardware_mudou'] = bool(
            st['ativo'] and st['id_selado']
            and st['id_selado'] != st['id_atual'])
        st['opcoes'] = {'usar_efi': self.cfg.get('usar_efi', True),
                        'incluir_disco': self.cfg.get('incluir_disco', True)}
        return st


if __name__ == '__main__':
    import sys
    if os.geteuid() != 0:
        sys.exit('Execute como root')
    if '--grub-fix' in sys.argv:
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        print(DiscoLuks(base).grub_corrigir())
