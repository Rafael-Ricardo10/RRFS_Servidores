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

v4.5 - ADULTERAÇÃO / POSTURA DE BOOT (detecção + revogação, sem TPM):
  * impressão do firmware (SecureBoot, SetupMode, PK, KEK, db) gravada ao
    selar e conferida a cada partida do serviço. Se mudou (BIOS resetada,
    Secure Boot desligado, chaves trocadas) o segredo da NVRAM é APAGADO:
    o próximo boot pede a senha e o evento vai ao log. "Atualizar ID" (com
    a senha) aceita o novo estado.
  * obter_status() passa a trazer 'postura' (checklist) e 'violacao'.
  LIMITE REAL: sem TPM, quem tem o servidor INTEIRO e consegue dar boot
  por outro sistema lê a NVRAM e deriva a chave. Isto aqui DETECTA e
  REVOGA depois do fato; só TPM (ou fator externo) impede de verdade.

v5.0 - TPM 2.0 (opcional, automático quando existe):
  * 2º ingrediente da chave: 'tpm.secret' = 256 bits aleatórios SELADOS no
    TPM com política de PCR (padrão: PCR 7 = estado/autoridades do Secure
    Boot). O TPM só entrega o segredo se o estado de boot medido for o
    original: pendrive/live com outro caminho de boot ou BIOS resetada
    mudam o PCR e o TPM RECUSA. A chave final precisa do TPM E da NVRAM.
  * exige Secure Boot LIGADO (sem ele o PCR 7 quase não varia); sem TPM,
    sem tpm2-tools ou sem Secure Boot o sistema continua como antes
    (NVRAM/IDs) e informa o motivo. Qualquer falha no boot => senha.
  * LIMITE CONHECIDO: com as chaves PADRÃO do Secure Boot, outro sistema
    assinado pela Microsoft (ex.: um Linux live) gera o MESMO PCR 7. Isso
    só se fecha com chaves de Secure Boot próprias + boot unificado
    assinado (não automatizado aqui).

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
import tempfile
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
GUID_GLOBAL = '8be4df61-93ca-11d2-aa0d-00e098032b8c'
GUID_DB = 'd719b2cb-3d3a-4596-a3bc-dad00e67656f'
VARS_BOOT = (('SecureBoot', GUID_GLOBAL), ('SetupMode', GUID_GLOBAL),
             ('PK', GUID_GLOBAL), ('KEK', GUID_GLOBAL), ('db', GUID_DB))
TPM_ARQS = ('tpm.pub', 'tpm.priv', 'tpm.pcrs', 'tpm.alg')
TPM_FERRAMENTAS = ('tpm2_createprimary', 'tpm2_createpolicy', 'tpm2_create',
                   'tpm2_load', 'tpm2_unseal', 'tpm2_flushcontext')
PCRS_PADRAO = 'sha256:7'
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

tpm_secret() {
    [ -r "$CFG/tpm.pub" ] && [ -r "$CFG/tpm.priv" ] && [ -r "$CFG/tpm.pcrs" ] || return 1
    alg=$(cat "$CFG/tpm.alg" 2>/dev/null); [ -n "$alg" ] || alg=ecc
    pcrs=$(cat "$CFG/tpm.pcrs")
    if [ -z "$RRFS_TESTE" ]; then
        modprobe tpm_tis 2>/dev/null; modprobe tpm_crb 2>/dev/null
        i=0
        while [ ! -e /dev/tpmrm0 ] && [ ! -e /dev/tpm0 ] && [ "$i" -lt 10 ]; do
            sleep 1; i=$((i+1))
        done
    fi
    if [ -z "$TPM2TOOLS_TCTI" ]; then
        if [ -e /dev/tpmrm0 ]; then export TPM2TOOLS_TCTI="device:/dev/tpmrm0"
        elif [ -e /dev/tpm0 ]; then export TPM2TOOLS_TCTI="device:/dev/tpm0"
        else return 1; fi
    fi
    T="/run/rrfs-tpm.$$"
    mkdir -p "$T" 2>/dev/null || return 1
    chmod 700 "$T" 2>/dev/null
    v=""
    if tpm2_createprimary -C o -G "$alg" -g sha256 -c "$T/p.ctx" -Q >/dev/null 2>&1; then
        tpm2_flushcontext -t >/dev/null 2>&1; tpm2_flushcontext -l >/dev/null 2>&1; tpm2_flushcontext -s >/dev/null 2>&1
        if tpm2_load -C "$T/p.ctx" -u "$CFG/tpm.pub" -r "$CFG/tpm.priv" -c "$T/s.ctx" -Q >/dev/null 2>&1; then
            tpm2_flushcontext -t >/dev/null 2>&1; tpm2_flushcontext -l >/dev/null 2>&1; tpm2_flushcontext -s >/dev/null 2>&1
            v=$(tpm2_unseal -c "$T/s.ctx" -p "pcr:$pcrs" 2>/dev/null | od -An -v -tx1 | tr -d ' \n')
            tpm2_flushcontext -t >/dev/null 2>&1; tpm2_flushcontext -l >/dev/null 2>&1; tpm2_flushcontext -s >/dev/null 2>&1
        fi
    fi
    rm -rf "$T"
    [ "${#v}" -eq 64 ] || return 1
    printf '%s' "$v"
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
            tpm.secret) v=$(tpm_secret) || return 1 ;;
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
for f in keyscript salt campos migracao.key tpm.pub tpm.priv tpm.pcrs tpm.alg; do
    [ -f "/etc/rrfs-luks/$f" ] && cp -p "/etc/rrfs-luks/$f" "${DESTDIR}/etc/rrfs-luks/$f"
done
if [ -f /etc/rrfs-luks/tpm.pub ]; then
    for b in tpm2_createprimary tpm2_load tpm2_unseal tpm2_flushcontext; do
        p=$(command -v "$b" 2>/dev/null)
        [ -n "$p" ] && [ -x "$p" ] && copy_exec "$p"
    done
    # o TCTI "device" é carregado por dlopen: copy_exec não o enxerga
    for l in /usr/lib/*/libtss2-tcti-device.so.* /usr/lib/libtss2-tcti-device.so.* \
             /lib/*/libtss2-tcti-device.so.*; do
        [ -e "$l" ] || continue
        copy_exec "$(readlink -f "$l")" "$(dirname "$l")/$(basename "$l")"
    done
    manual_add_modules tpm tpm_tis_core tpm_tis tpm_crb 2>/dev/null || true
fi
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


def _efivar(nome, guid):
    """Conteúdo (sem os 4 bytes de atributos) de uma variável UEFI."""
    d = os.environ.get('RRFS_EFIVARS_DIR', '/sys/firmware/efi/efivars')
    try:
        with open(os.path.join(d, f'{nome}-{guid}'), 'rb') as f:
            return f.read()[4:]
    except OSError:
        return None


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
        self._tpm_cache = None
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
        cfg.setdefault('travar_se_violar', True)
        cfg.setdefault('usar_tpm', True)
        cfg.setdefault('tpm_ativo', False)
        cfg.setdefault('tpm_pcrs', PCRS_PADRAO)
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
        if campo == 'tpm.secret':
            return self._tpm_segredo_atual()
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
            elif c == 'tpm.secret' and len(v) >= 64:
                b = 128
            # disco.serial/vendor/nome: identificam, mas NÃO são segredo
            bits += b
            mascara = ('•' * max(len(v) - 4, 0) + v[-4:]) if v else '—'
            if c == 'efi.secret' and v:
                mascara = '256 bits na NVRAM da placa'
            if c == 'tpm.secret' and v:
                mascara = 'selado no TPM (PCR ' + ','.join(
                    x for x in (self.cfg.get('tpm_pcrs') or PCRS_PADRAO
                                ).split(':')[-1].split(',')) + ')'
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

    # ── TPM 2.0 ───────────────────────────────────────────
    @staticmethod
    def _tpm_env():
        env = dict(os.environ)
        if not env.get('TPM2TOOLS_TCTI'):
            for d in ('/dev/tpmrm0', '/dev/tpm0'):
                if os.path.exists(d):
                    env['TPM2TOOLS_TCTI'] = f'device:{d}'
                    break
        return env

    def _modo_boot(self):
        """'uefi_sb' | 'uefi' | 'legacy'."""
        if not self._uefi():
            return 'legacy'
        sb = _efivar('SecureBoot', GUID_GLOBAL)
        sm = _efivar('SetupMode', GUID_GLOBAL)
        if sb is not None and sb[-1:] == b'\x01' and \
                sm is not None and sm[-1:] == b'\x00':
            return 'uefi_sb'
        return 'uefi'

    @staticmethod
    def _flush(env):
        for k in ('-t', '-l', '-s'):          # objetos transitórios e sessões
            _run(['tpm2_flushcontext', k], env=env, timeout=20)

    def _ler_pcrs(self, banco, lista):
        """{n: 'hex'} via tpm2_pcrread (vazio se falhar)."""
        rc, out, _ = _run(['tpm2_pcrread', f'{banco}:' + ','.join(
            str(x) for x in lista)], env=self._tpm_env(), timeout=30)
        self._flush(self._tpm_env())
        res = {}
        if rc == 0:
            for m in re.finditer(r'^\s*(\d+)\s*:\s*0x([0-9A-Fa-f]+)\s*$',
                                 out, re.M):
                res[int(m.group(1))] = m.group(2).lower()
        return res

    def _tpm_plano(self, modo=None):
        """Escolhe banco e PCRs conforme o boot. Só entram PCRs que a
        BIOS realmente mede (valor diferente de 00..00 e ff..ff).
        -> dict(ok, banco, pcrs, ancora, ref, motivo)."""
        modo = modo or self._modo_boot()
        desejo, ancora = {'uefi_sb': ([7], 7), 'uefi': ([0, 5, 7], 5),
                          'legacy': ([0, 4, 5], 4)}[modo]
        forcar = str(self.cfg.get('tpm_pcrs_forcar') or '')
        if re.match(r'^\d{1,2}(,\d{1,2})*$', forcar):
            desejo = [int(x) for x in forcar.split(',')]
            ancora = desejo[0]
        for banco in ('sha256', 'sha1'):
            v = self._ler_pcrs(banco, desejo)
            med = [n for n in desejo if n in v and
                   set(v[n]) not in ({'0'}, {'f'})]
            if ancora in med:
                return {'ok': True, 'banco': banco, 'ancora': ancora,
                        'pcrs': f'{banco}:' + ','.join(str(n) for n in med),
                        'ref': {str(n): v[n] for n in med}, 'motivo': ''}
        return {'ok': False, 'banco': '', 'ancora': ancora, 'pcrs': '',
                'ref': {}, 'motivo':
                f'a BIOS não mede o PCR {ancora} neste modo de boot '
                f'({modo}); o TPM não distinguiria outro sistema.'}

    def _instalar_tpm_tools(self):
        """Instala o tpm2-tools sozinho (apt) se faltar. -> bool."""
        if all(shutil.which(x) for x in TPM_FERRAMENTAS):
            return True
        env = dict(os.environ, DEBIAN_FRONTEND='noninteractive')
        _run(['apt-get', 'update', '-qq'], env=env, timeout=300)
        rc, _, err = _run(['apt-get', 'install', '-y', '-qq', 'tpm2-tools'],
                          env=env, timeout=900)
        ok = rc == 0 and all(shutil.which(x) for x in TPM_FERRAMENTAS)
        self._evento('tpm2-tools instalado.' if ok else
                     'Não consegui instalar o tpm2-tools: ' + err[-120:])
        return ok

    def _tpm_estado(self, instalar=False):
        """O que existe e se dá para usar. ok = TPM2 + ferramentas +
        plano de PCR válido para o modo de boot (Legacy, UEFI, UEFI+SB)."""
        d = '/sys/class/tpm/tpm0'
        versao = _ler(os.path.join(d, 'tpm_version_major')).strip()
        no_dev = bool(os.environ.get('TPM2TOOLS_TCTI')) or any(
            os.path.exists(x) for x in ('/dev/tpmrm0', '/dev/tpm0'))
        presente = no_dev and (versao in ('', '2'))
        if presente and instalar:
            self._instalar_tpm_tools()
        ferr = all(shutil.which(x) for x in TPM_FERRAMENTAS)
        modo = self._modo_boot()
        plano = {'ok': False, 'pcrs': '', 'motivo': ''}
        if presente and ferr:
            plano = self._tpm_plano(modo)
        if not presente:
            motivo = 'Este computador não tem TPM 2.0 (ou está desligado ' \
                     'na BIOS: procure PTT/fTPM).'
        elif not ferr:
            motivo = 'Falta o pacote tpm2-tools (será instalado ao ativar).'
        elif not plano['ok']:
            motivo = plano['motivo']
        else:
            motivo = ''
        return {'presente': presente, 'ferramentas': ferr, 'modo': modo,
                'secureboot': modo == 'uefi_sb', 'pcrs': plano['pcrs'],
                'ok': presente and ferr and plano['ok'], 'motivo': motivo,
                'plano': plano}

    def _tpm_pcrs(self):
        pcrs = str(self.cfg.get('tpm_pcrs') or PCRS_PADRAO)
        return pcrs if re.match(r'^sha(1|256):\d{1,2}(,\d{1,2})*$', pcrs) \
            else PCRS_PADRAO

    def _tpm_abrir(self, pub, priv, alg, pcrs):
        """Abre o segredo selado. -> bytes (32) ou None."""
        env = self._tpm_env()
        tmp = tempfile.mkdtemp(prefix='.rrfs-tpm-', dir=(
            '/dev/shm' if os.path.isdir('/dev/shm') else None))
        flush = lambda: self._flush(env)                                # noqa
        p = lambda n: os.path.join(tmp, n)                               # noqa
        try:
            rc, _, _ = _run(['tpm2_createprimary', '-C', 'o', '-G', alg,
                             '-g', 'sha256', '-c', p('p.ctx'), '-Q'],
                            env=env, timeout=120)
            flush()
            if rc != 0:
                return None
            rc, _, _ = _run(['tpm2_load', '-C', p('p.ctx'), '-u', pub, '-r',
                             priv, '-c', p('s.ctx'), '-Q'], env=env,
                            timeout=60)
            flush()
            if rc != 0:
                return None
            rc, _, _ = _run(['tpm2_unseal', '-c', p('s.ctx'), '-p',
                             f'pcr:{pcrs}', '-o', p('out.bin'), '-Q'],
                            env=env, timeout=60)
            flush()
            if rc != 0:
                return None
            with open(p('out.bin'), 'rb') as f:
                dado = f.read()
            return dado if len(dado) == 32 else None
        except OSError:
            return None
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def _tpm_segredo_atual(self):
        """Hex do segredo selado (abre no TPM; cache só na memória)."""
        if self._tpm_cache:
            return self._tpm_cache
        d = lambda n: os.path.join(CFG_DIR, n)                           # noqa
        if not all(os.path.exists(d(n)) for n in TPM_ARQS):
            return ''
        v = self._tpm_abrir(d('tpm.pub'), d('tpm.priv'),
                            _ler(d('tpm.alg')).strip() or 'ecc',
                            _ler(d('tpm.pcrs')).strip() or PCRS_PADRAO)
        self._tpm_cache = v.hex() if v else None
        return self._tpm_cache or ''

    def _tpm_limpar(self):
        self._tpm_cache = None
        for n in TPM_ARQS:
            try:
                os.remove(os.path.join(CFG_DIR, n))
            except OSError:
                pass

    def _tpm_selar(self, plano=None):
        """Cria um segredo de 256 bits, sela no TPM (política de PCR),
        CONFERE que abre e só então grava em CFG_DIR. -> (ok, erro)."""
        plano = plano or self._tpm_plano()
        if not plano['ok']:
            return False, plano['motivo']
        pcrs = plano['pcrs']
        env = self._tpm_env()
        tmp = tempfile.mkdtemp(prefix='.rrfs-tpm-', dir=(
            '/dev/shm' if os.path.isdir('/dev/shm') else None))
        p = lambda n: os.path.join(tmp, n)                               # noqa
        flush = lambda: self._flush(env)                                # noqa
        try:
            segredo = os.urandom(32)
            fd = os.open(p('secret.bin'), os.O_WRONLY | os.O_CREAT, 0o600)
            with os.fdopen(fd, 'wb') as f:
                f.write(segredo)
            ultimo = ''
            alg_ok = ''
            flush()
            for alg in ('ecc', 'rsa'):
                rc, _, err = _run(['tpm2_createprimary', '-C', 'o', '-G',
                                   alg, '-g', 'sha256', '-c', p('p.ctx'),
                                   '-Q'], env=env, timeout=120)
                flush()
                if rc != 0:
                    ultimo = err
                    continue
                rc, _, err = _run(['tpm2_createpolicy', '--policy-pcr', '-l',
                                   pcrs, '-L', p('pol.dat'), '-Q'],
                                  env=env, timeout=60)
                flush()
                if rc != 0:
                    ultimo = err
                    continue
                rc, _, err = _run(['tpm2_create', '-C', p('p.ctx'), '-L',
                                   p('pol.dat'), '-i', p('secret.bin'), '-u',
                                   p('s.pub'), '-r', p('s.priv'), '-Q'],
                                  env=env, timeout=60)
                flush()
                if rc != 0:
                    ultimo = err
                    continue
                alg_ok = alg
                break
            if not alg_ok:
                return False, (ultimo or 'falha ao selar no TPM').strip()[-200:]
            if self._tpm_abrir(p('s.pub'), p('s.priv'), alg_ok,
                               pcrs) != segredo:
                return False, ('o segredo selado não abriu de volta neste '
                               'estado de boot')
            os.makedirs(CFG_DIR, mode=0o700, exist_ok=True)
            _escrever(os.path.join(CFG_DIR, 'tpm.alg'), alg_ok, 0o600)
            _escrever(os.path.join(CFG_DIR, 'tpm.pcrs'), pcrs, 0o600)
            for n in ('pub', 'priv'):
                shutil.copyfile(p(f's.{n}'),
                                os.path.join(CFG_DIR, f'tpm.{n}'))
                os.chmod(os.path.join(CFG_DIR, f'tpm.{n}'), 0o600)
            self._tpm_cache = segredo.hex()
            self.cfg.update(tpm_pcrs=pcrs, tpm_modo=self._modo_boot(),
                            tpm_pcr_ref=plano['ref'])
            return True, ''
        except Exception as e:
            logger.error(f'tpm selar: {e}')
            return False, str(e)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def _verificar_tpm(self):
        """No boot: o selo ainda abre? Se não, o estado de boot mudou."""
        if not self.cfg.get('tpm_ativo'):
            return
        self._tpm_cache = None
        if not self._tpm_segredo_atual():
            qual = ''
            try:
                banco, lst = self._tpm_pcrs().split(':')
                atual = self._ler_pcrs(banco, lst.split(','))
                ref = self.cfg.get('tpm_pcr_ref') or {}
                mud = [n for n, h in ref.items() if atual.get(int(n)) != h]
                if mud:
                    qual = ' PCR alterado(s): ' + ','.join(sorted(mud)) + '.'
            except Exception:
                pass
            self._evento('ALERTA: o TPM não abre mais o selo (estado de '
                         'boot mudou, BIOS/boot loader atualizado ou TPM '
                         'trocado). O próximo boot pedirá a senha; use '
                         '"Atualizar ID".' + qual)

    def _initramfs_ok(self, campos=None):
        """O initramfs do kernel atual contém o keyscript e os dados?"""
        rel = os.uname().release
        img = f'/boot/initrd.img-{rel}'
        rc, out, _ = _run(['lsinitramfs', img], timeout=120)
        ok = rc == 0 and 'etc/rrfs-luks/keyscript' in out \
            and 'etc/rrfs-luks/salt' in out
        campos = self.cfg.get('campos') if campos is None else campos
        if ok and 'tpm.secret' in (campos or []):
            ok = ('etc/rrfs-luks/tpm.pub' in out and 'tpm2_unseal' in out
                  and 'libtss2-tcti-device' in out)
            if ok and os.path.isdir(
                    f'/lib/modules/{rel}/kernel/drivers/char/tpm'):
                ok = 'tpm_crb' in out or 'tpm_tis' in out
        return ok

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
        if not self._initramfs_ok(campos):
            raise RuntimeError('O initramfs não recebeu o keyscript'
                               + (' / as ferramentas do TPM.'
                                  if 'tpm.secret' in campos else '.'))

    def _remover_boot(self):
        bak = os.path.join(CFG_DIR, 'crypttab.original')
        if os.path.exists(bak):
            shutil.copyfile(bak, CRYPTTAB)
        for c in (HOOK,):
            if os.path.exists(c):
                os.remove(c)
        self._tpm_limpar()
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

    # ── adulteração / postura de boot ─────────────────────
    def impressao_boot(self):
        """Resumo do estado do firmware. {} se não for UEFI."""
        if not self._uefi():
            return {}
        out = {}
        for nome, guid in VARS_BOOT:
            v = _efivar(nome, guid)
            if v is None:
                out[nome] = 'ausente'
            elif nome in ('SecureBoot', 'SetupMode'):
                out[nome] = v.hex()
            else:
                out[nome] = hashlib.sha256(v).hexdigest()[:16]
        return out

    def _revogar_segredo_efi(self):
        """Apaga o segredo da NVRAM: o keyscript não deriva mais a chave e
        o boot pede a senha. A senha original NÃO é afetada."""
        _, arq = _caminhos_env()
        try:
            if not os.path.exists(arq):
                return True
            _run(['chattr', '-i', arq])
            os.remove(arq)
            return not os.path.exists(arq)
        except OSError as e:
            logger.error(f'revogar segredo efi: {e}')
            return False

    def _verificar_adulteracao(self):
        if not self.cfg.get('ativo'):
            return
        atual = self.impressao_boot()
        if not atual:
            return
        ref = self.cfg.get('impressao_boot')
        if not ref:                      # 1ª vez após atualizar: registra
            self.cfg['impressao_boot'] = atual
            self._salvar()
            self._evento('Impressão do firmware registrada (vigilância '
                         'de adulteração ligada)')
            return
        dif = [k for k in sorted(set(ref) | set(atual))
               if ref.get(k) != atual.get(k)]
        if not dif:
            if self.cfg.pop('violacao', None):
                self._salvar()
            return
        v = {'em': datetime.now().isoformat(timespec='minutes'),
             'itens': dif, 'revogado': False}
        self._evento('ALERTA: o firmware/boot mudou (' + ', '.join(dif)
                     + '). BIOS resetada, Secure Boot alterado ou chaves '
                     'trocadas?')
        if self.cfg.get('travar_se_violar', True):
            v['revogado'] = self._revogar_segredo_efi()
            self._evento('Desbloqueio automático REVOGADO: o próximo boot '
                         'pedirá a senha. Use "Atualizar ID" para aceitar '
                         'o novo estado.' if v['revogado'] else
                         'FALHA ao revogar o segredo da NVRAM.')
        self.cfg['violacao'] = v
        self._salvar()

    def nivel_seguranca(self):
        """Resumo para o cliente: modo de boot, TPM e nível atual."""
        modo = self._modo_boot()
        te = self._tpm_estado()
        ativo = bool(self.cfg.get('ativo'))
        tpm_on = bool(self.cfg.get('tpm_ativo'))
        nvram = bool(self.cfg.get('usar_efi')) and \
            'efi.secret' in (self.cfg.get('campos') or [])
        viol = bool(self.cfg.get('violacao'))
        rot_modo = {'uefi_sb': 'UEFI + Secure Boot', 'uefi': 'UEFI',
                    'legacy': 'BIOS Legacy'}[modo]
        det, passos = [], []
        if not ativo:
            nivel, txt = 'manual', 'Senha manual a cada boot (sem ' \
                'desbloqueio automático)'
        elif tpm_on and modo == 'uefi_sb':
            nivel, txt = 'forte', 'Forte: TPM + Secure Boot'
        elif tpm_on and modo == 'uefi':
            nivel, txt = 'boa', 'Boa: TPM sem Secure Boot'
            passos.append('Ligue o Secure Boot na BIOS e use "Atualizar ID" '
                          'para o nível forte.')
        elif tpm_on:
            nivel, txt = 'media', 'Média: TPM em BIOS Legacy'
            passos.append('Migre o servidor para UEFI + Secure Boot (o '
                          'TPM em Legacy mede pouco do boot).')
        elif nvram:
            nivel, txt = 'media', 'Média: segredo na NVRAM (sem TPM)'
        else:
            nivel, txt = 'fraca', 'Fraca: só IDs da placa/disco'
        if viol:
            nivel, txt = 'fraca', 'ALERTA: violação detectada — ' + txt
        if ativo and not tpm_on:
            if te['presente']:
                passos.append('TPM detectado mas não usado: ' + (
                    te['motivo'] or 'use "Atualizar ID" para selar nele.'))
            else:
                passos.append('Sem TPM 2.0: ative PTT/fTPM na BIOS, se a '
                              'placa tiver.')
        if modo == 'legacy':
            det.append('Legacy: sem NVRAM UEFI e sem Secure Boot; o '
                       'segredo extra vem só do TPM (se houver).')
        if not ativo:
            passos.append('Ative o desbloqueio automático para o '
                          'servidor reiniciar sozinho.')
        for p in self.postura()['itens']:
            if not p['ok'] and p['gravidade'] in ('alta', 'media') \
                    and p['id'] in ('grub', 'bios', 'usb'):
                passos.append(p['texto'])
        return {'modo_boot': modo, 'rotulo_modo': rot_modo,
                'tpm_presente': te['presente'], 'tpm_ativo': tpm_on,
                'tpm_pcrs': self.cfg.get('tpm_pcrs') if tpm_on else '',
                'secureboot': modo == 'uefi_sb', 'ativo': ativo,
                'nivel': nivel, 'rotulo': txt, 'detalhes': det,
                'proximos_passos': passos}

    def postura(self):
        itens = []

        def add(i, ok, texto, grav='alta'):
            itens.append({'id': i, 'ok': bool(ok), 'texto': texto,
                          'gravidade': grav})
        uefi = self._uefi()
        sb, sm = _efivar('SecureBoot', GUID_GLOBAL), \
            _efivar('SetupMode', GUID_GLOBAL)
        boot = self.cfg.get('boot', {})
        try:
            with open(os.path.join(self.base_dir, 'dados',
                                   'hardware.json')) as f:
                hw = json.load(f)
        except Exception:
            hw = {}
        tpm_on = bool(self.cfg.get('tpm_ativo'))
        add('uefi', uefi, 'Boot UEFI (permite NVRAM e Secure Boot)',
            'media' if tpm_on else 'alta')
        if uefi:
            add('nvram', len(self._efi_secret()) >= 64,
                'Segredo de 256 bits na NVRAM da placa')
            add('secureboot', sb is not None and sb[-1:] == b'\x01',
                'Secure Boot ligado (impede boot de pendrive não assinado)')
            add('setupmode', sm is not None and sm[-1:] == b'\x00',
                'Chaves do Secure Boot instaladas (fora do Setup Mode)',
                'media')
        add('grub', self._grub_protegido(),
            'Senha do GRUB (impede editar entradas de boot)')
        add('bios', boot.get('bios'),
            'Senha de administrador da BIOS/UEFI (confirmado por você)')
        add('usb', boot.get('usb'),
            'Boot por USB/rede desativado na BIOS (confirmado por você)')
        add('migracao', not self.cfg.get('migracao', {}).get('ativa'),
            'Modo mudança de hardware desligado (chave em claro no /boot)')
        add('hw_usb', hw.get('usb_todos'),
            'RRFS bloqueia USB novo (vale só com o sistema em execução)',
            'baixa')
        te = self._tpm_estado()
        add('tpm', self.cfg.get('tpm_ativo'),
            'Desbloqueio selado no TPM (' + self._tpm_pcrs() + ')'
            if te['presente'] else
            'TPM 2.0 não encontrado (ligue PTT/fTPM na BIOS, se existir)',
            'alta' if te['presente'] else 'info')
        pend = [i for i in itens if not i['ok'] and i['gravidade'] != 'info']
        if self.cfg.get('tpm_ativo'):
            nivel = 'forte (TPM + NVRAM)' if self._modo_boot() == 'uefi_sb' \
                else 'TPM (' + self._modo_boot() + ')'
        elif self.cfg.get('ativo'):
            nivel = 'média (NVRAM)' if self.cfg.get('usar_efi') \
                else 'fraca (IDs da placa)'
        else:
            nivel = 'desligado'
        return {'itens': itens, 'pendencias': len(pend), 'nivel': nivel,
                'tpm': te,
                'limite': 'Sem TPM, quem tem o servidor inteiro e consegue '
                          'dar boot por outro sistema (BIOS resetada) lê a '
                          'NVRAM e abre o disco. O RRFS detecta a mudança '
                          'e revoga o desbloqueio automático no boot '
                          'seguinte.'}

    # ── API: selar / atualizar ID ─────────────────────────
    def selar(self, senha, usar_efi=True, incluir_disco=True,
              usar_tpm=None):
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
            self._tpm_cache = None
            usar_tpm = self.cfg.get('usar_tpm', True) if usar_tpm is None \
                else bool(usar_tpm)
            aviso_tpm = ''
            com_tpm = False
            if usar_tpm:
                e = self._tpm_estado(instalar=True)
                if e['ok']:
                    ok, err = self._tpm_selar(e['plano'])
                    if not ok:
                        self._tpm_limpar()
                        return {'sucesso': False,
                                'erro': f'TPM: {err}. Nada foi alterado.'}
                    campos.append('tpm.secret')
                    com_tpm = True
                else:
                    aviso_tpm = ' TPM NÃO usado: ' + e['motivo']
            if not com_tpm:
                self._tpm_limpar()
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
            self.cfg.update(ativo=True, usar_efi=usar_efi, usar_tpm=usar_tpm,
                            tpm_ativo=com_tpm,
                            incluir_disco=bool(incluir_disco), campos=campos,
                            id_selado=self.id_digital(campos, dev),
                            selado_em=datetime.now().isoformat(
                                timespec='minutes'))
            self.cfg['impressao_boot'] = self.impressao_boot()
            self.cfg.pop('violacao', None)
            self._salvar()
            self._evento('Desbloqueio automático ATIVADO '
                         f"({av['forca']}, ID {self.cfg['id_selado']})")
            nivel = ('TPM + NVRAM' if com_tpm and usar_efi else 'TPM' if com_tpm else
                     'NVRAM' if usar_efi else 'IDs da placa')
            return {'sucesso': True, 'tpm': com_tpm, 'mensagem':
                    f'Desbloqueio automático ativado (proteção: {nivel}). '
                    'A senha original continua valendo e será pedida se o '
                    'hardware ou o estado de boot mudar.' + aviso_tpm}

    def atualizar_id(self, senha):
        return self.selar(senha, self.cfg.get('usar_efi', True),
                          self.cfg.get('incluir_disco', True),
                          self.cfg.get('usar_tpm', True))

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
            self.cfg.update(ativo=False, id_selado='', selado_em='',
                            tpm_ativo=False)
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
                self._verificar_tpm()
                self._verificar_adulteracao()
                return
            self._pos_boot_migracao()
        except Exception as e:
            logger.error(f'pos_boot: {e}')

    def _pos_boot_migracao(self):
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

    def _concluir_migracao(self, dev, chave_mig, det):
        campos = self.cfg.get('campos') or self._campos(
            self.cfg.get('usar_efi', True) and self._uefi(),
            self.cfg.get('incluir_disco', True))
        campos = list(campos)
        if 'tpm.secret' in campos:         # o TPM antigo ficou para trás
            campos.remove('tpm.secret')
            self._tpm_limpar()
            self.cfg['tpm_ativo'] = False
            e = self._tpm_estado(instalar=True)
            if self.cfg.get('usar_tpm', True) and e['ok']:
                ok, err = self._tpm_selar(e['plano'])
                if ok:
                    campos.append('tpm.secret')
                    self.cfg['tpm_ativo'] = True
                else:
                    self._tpm_limpar()
                    self._evento(f'TPM do novo hardware não selado: {err}')
            else:
                self._evento('Novo hardware sem TPM utilizável: '
                             + e['motivo'])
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
        self.cfg['impressao_boot'] = self.impressao_boot()
        self.cfg.pop('violacao', None)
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
        st['postura'] = self.postura()
        st['seguranca'] = self.nivel_seguranca()
        st['violacao'] = self.cfg.get('violacao')
        st['travar_se_violar'] = bool(self.cfg.get('travar_se_violar', True))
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
                        'usar_tpm': self.cfg.get('usar_tpm', True),
                        'incluir_disco': self.cfg.get('incluir_disco', True)}
        return st


if __name__ == '__main__':
    import sys
    if os.geteuid() != 0:
        sys.exit('Execute como root')
    if '--grub-fix' in sys.argv:
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        print(DiscoLuks(base).grub_corrigir())
