#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""disco_luks.py - RRFS v6: senha do LUKS e estado do disco. O desbloqueio à
distância está em disco_remoto.py. O automático por hardware foi removido."""
import os
import re
import json
import time
import logging
import subprocess
import threading

from modulos import boot_hash

logger = logging.getLogger('RRFS.Luks')

CFG_DIR = '/etc/rrfs-luks'
CRYPTTAB = '/etc/crypttab'
GRUB_CFG = '/boot/grub/grub.cfg'
PBKDF_EXTRA = []
ANTIGO_SLOTS = (5, 6, 7)        # slots usados pelas versões anteriores
ANTIGO_ARQS = ('keyscript', 'salt', 'campos', 'migracao.key', 'tpm.pub',
               'tpm.priv', 'tpm.pcrs', 'tpm.alg')
ANTIGO_HOOK = '/etc/initramfs-tools/hooks/rrfs-luks'
ANTIGO_EFI = ('/sys/firmware/efi/efivars/'
              'RRFSKey-6f8a2c1e-3b4d-4e5f-9a7b-1c2d3e4f5a6b')


def _run(args, entrada=None, timeout=60, env=None):
    """subprocess sem shell. entrada: bytes (senha vai por stdin)."""
    try:
        r = subprocess.run(args, input=entrada, capture_output=True,
                           timeout=timeout, env=env)
        return r.returncode, r.stdout.decode('utf-8', 'replace'), \
            r.stderr.decode('utf-8', 'replace')
    except Exception as e:
        return -1, '', str(e)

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


def crypttab(texto, nome, script, antigo_so=False):
    """Liga (script) ou desliga (None) o keyscript do RRFS no mapeamento."""
    saida, achou = [], False
    for ln in texto.split('\n'):
        p = ln.split()
        if len(p) >= 2 and not ln.lstrip().startswith('#') \
                and (nome is None or p[0] == nome):
            achou = True
            ops = p[3].split(',') if len(p) > 3 else ['luks']
            nossos = [o for o in ops if o.startswith('keyscript=' + CFG_DIR)]
            if antigo_so:
                nossos = [o for o in nossos if o.endswith('/keyscript')]
            if script and any(o.startswith('keyscript=') and o not in nossos
                              for o in ops):
                raise ValueError('O crypttab já usa outro keyscript.')
            if nossos or script:
                ops = [o for o in ops
                       if o not in nossos and o != 'tries=0']
                if script:       # tries=0: senha errada não trava o boot
                    ops += [f'keyscript={script}', 'tries=0']
                ln = '\t'.join([p[0], p[1], 'none', ','.join(ops)])
        saida.append(ln)
    if script and not achou:
        raise ValueError('Mapeamento não encontrado no crypttab.')
    return '\n'.join(saida)


class DiscoLuks:

    def __init__(self, base_dir):
        self.base_dir = base_dir
        self._path = os.path.join(base_dir, 'dados', 'luks.json')
        self._lock = threading.Lock()
        self._eventos = []
        try:
            with open(self._path, encoding='utf-8') as f:
                self.cfg = json.load(f)
        except Exception:
            self.cfg = {}
        self.cfg.setdefault('boot', {})

    def _salvar(self):
        try:
            _escrever(self._path, json.dumps(self.cfg, indent=2), 0o600)
        except Exception as e:
            logger.error(f'luks salvar: {e}')

    def _evento(self, msg):
        self._eventos.append(time.strftime('%d/%m %H:%M ') + msg)
        del self._eventos[:-12]
        logger.error(f'LUKS: {msg}')       # vai ao erros.log (auditoria)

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

    def _update_initramfs(self):
        with boot_hash.autorizada():     # alteração feita pelo RRFS
            rc, _, err = _run(['update-initramfs', '-u', '-k', 'all'],
                              timeout=900)
        return rc == 0, err.strip()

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
            return {'sucesso': True, 'mensagem':
                    'Senha do LUKS alterada. No próximo desbloqueio use a '
                    'senha nova.'}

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
            with boot_hash.autorizada():
                _escrever(GRUB_CFG, novo, 0o444)
        return n

    def remover_antigo(self):
        """Desinstala o desbloqueio automático por hardware, se existir."""
        arqs = [os.path.join(CFG_DIR, n) for n in ANTIGO_ARQS]
        if not any(map(os.path.exists, arqs + [ANTIGO_HOOK, ANTIGO_EFI])):
            return
        texto = _ler(CRYPTTAB)
        novo = crypttab(texto, None, None, antigo_so=True)
        if novo != texto:
            _escrever(CRYPTTAB, novo, 0o644)
        for p in arqs:
            _apagar_seguro(p)
        if os.path.exists(ANTIGO_HOOK):
            os.remove(ANTIGO_HOOK)
        if os.path.exists(ANTIGO_EFI):
            _run(['chattr', '-i', ANTIGO_EFI])
            try:
                os.remove(ANTIGO_EFI)
            except OSError as e:
                logger.error(f'segredo antigo: {e}')
        ok, err = self._update_initramfs()
        self.cfg['ativo'] = False
        self._salvar()
        self._evento('Desbloqueio automático antigo removido' if ok else
                     'Falha no initramfs ao remover o antigo: ' + err[-150:])

    def pos_boot(self):
        """Na partida: limpa o antigo e mantém as redes do boot em dia."""
        from modulos import disco_remoto
        try:
            with self._lock:
                self.remover_antigo()
        except Exception as e:
            logger.error(f'remover antigo: {e}')
        while True:
            try:
                disco_remoto.sincronizar(self)
            except Exception as e:
                logger.error(f'sincronizar redes do boot: {e}')
            time.sleep(120)

    def _estado_boot(self):
        st = boot_hash.status()
        ruim = st == 'alterado'
        return {'boot_ok': not ruim, 'boot_atualizando': st == 'atualizando',
                'boot_mudou': boot_hash.mudancas()[:12] if ruim else [],
                'boot_interrompido': ruim and boot_hash.interrompida()}

    def obter_status(self):
        det = self._detectar()
        return {'luks': det['luks'], 'dispositivo': det.get('dispositivo', ''),
                'motivo': det['motivo'], 'ativo': bool(self.cfg.get('remoto')),
                'redes_boot': self.cfg.get('redes_boot', []),
                'redes_fora': self.cfg.get('redes_fora', []),
                'eventos': list(self._eventos),
                **self._estado_boot()}


if __name__ == '__main__':
    import sys
    if os.geteuid() == 0 and '--grub-fix' in sys.argv:
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        print(DiscoLuks(base).grub_corrigir())
