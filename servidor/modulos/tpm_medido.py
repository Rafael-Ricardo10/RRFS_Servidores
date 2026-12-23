#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tpm_medido.py - boot MEDIDO pelo TPM 2.0 (chip, Intel PTT, AMD fTPM).

O firmware, o GRUB e o kernel registram no TPM o resumo de tudo que carregam,
ANTES de executar, e o TPM assina o resultado (PCRs). O cliente refaz a conta
com o registro de eventos e confere ITEM POR ITEM contra a POLÍTICA aprovada:
  - PCR 0, 2 e 7 (firmware / Secure Boot): valores exatos da ativação;
  - PCR 4 e 9 (programas e arquivos carregados): só os do /boot aprovado;
  - PCR 8 (comandos do GRUB): só a linha de kernel aprovada e comandos que
    existem no grub.cfg.
Por isso atualização de kernel não exige prever nada: a política é refeita a
partir do /boot novo, pelo próprio servidor, quando o apt o altera."""
import hashlib
import json
import os
import re
import struct

PCRS = (0, 2, 4, 7, 8, 9)
LISTA = 'sha256:' + ','.join(map(str, PCRS))
LOG = '/sys/kernel/security/tpm0/binary_bios_measurements'
TAM = {0x4: 20, 0xB: 32, 0xC: 48, 0xD: 64, 0x12: 32}
CHAVE_ATRIB = ('fixedtpm|fixedparent|sensitivedataorigin|userwithauth|'
               'restricted|sign|noda')
PAI_ATRIB = ('fixedtpm|fixedparent|sensitivedataorigin|userwithauth|'
             'restricted|decrypt|noda')


def disponivel():
    return os.path.exists('/dev/tpmrm0')


def _tpm(args):
    from modulos import disco_luks as dl
    env = dict(os.environ)
    env.setdefault('TPM2TOOLS_TCTI', 'device:/dev/tpmrm0')
    rc, out, err = dl._run(['tpm2'] + args, env=env, timeout=120)
    if rc:
        raise RuntimeError(f'TPM ({args[0]}): {err.strip()[-200:]}')
    return out


def _limpar_objetos():
    if 'tpmrm' not in os.environ.get('TPM2TOOLS_TCTI', 'tpmrm'):
        _tpm(['flushcontext', '-t'])      # só sem o gerenciador do kernel


def criar_chave(pasta, tmp='/run/rrfs-tpm'):
    """-> chave pública (PEM). ak.pub/ak.priv só funcionam NESTE TPM."""
    os.makedirs(tmp, mode=0o700, exist_ok=True)
    p, k = os.path.join(tmp, 'p.ctx'), os.path.join(tmp, 'ak.ctx')
    pub, priv = os.path.join(pasta, 'ak.pub'), os.path.join(pasta, 'ak.priv')
    pem = os.path.join(tmp, 'ak.pem')
    _limpar_objetos()
    _tpm(['createprimary', '-C', 'o', '-G', 'ecc', '-g', 'sha256',
          '-a', PAI_ATRIB, '-c', p])
    _limpar_objetos()
    _tpm(['create', '-C', p, '-G', 'ecc:ecdsa-sha256:null', '-g', 'sha256',
          '-a', CHAVE_ATRIB, '-u', pub, '-r', priv])
    _limpar_objetos()
    _tpm(['load', '-C', p, '-u', pub, '-r', priv, '-c', k])
    _limpar_objetos()
    _tpm(['readpublic', '-c', k, '-f', 'pem', '-o', pem])
    _limpar_objetos()
    with open(pem) as f:
        return f.read()


def ler_pcrs(tmp='/run/rrfs-tpm'):
    os.makedirs(tmp, mode=0o700, exist_ok=True)
    arq = os.path.join(tmp, 'pcr.bin')
    _tpm(['pcrread', LISTA, '-o', arq])
    with open(arq, 'rb') as f:
        b = f.read()
    return {str(n): b[i * 32:i * 32 + 32].hex() for i, n in enumerate(PCRS)}


def ler_eventos(dados):
    """Registro TCG -> (eventos [(pcr, sha256)], localidade inicial)."""
    pos = 32 + struct.unpack_from('<I', dados, 28)[0]   # cabeçalho antigo
    eventos, local = [], 0
    while pos + 12 <= len(dados):
        pcr, tipo, qtd = struct.unpack_from('<III', dados, pos)
        pos += 12
        if pcr == 0xFFFFFFFF:
            break
        sha = b''
        for _ in range(qtd):
            alg = struct.unpack_from('<H', dados, pos)[0]
            pos += 2
            if alg == 0xB:
                sha = dados[pos:pos + 32]
            pos += TAM[alg]
        tam = struct.unpack_from('<I', dados, pos)[0]
        pos += 4
        ev = dados[pos:pos + tam]
        pos += tam
        if tipo == 3:                          # EV_NO_ACTION: não estende
            if ev.startswith(b'StartupLocality\0') and len(ev) > 16:
                local = ev[16]
            continue
        if not sha:
            raise RuntimeError('o registro do TPM não usa SHA-256')
        eventos.append((pcr, tipo, sha.hex(), ev))
    return eventos, local


# comandos que nunca são aceitos, mesmo que o nome apareça no grub.cfg
PERIGOSOS = {'write_byte', 'write_word', 'write_dword', 'write_bytes',
             'memrw', 'cutmem', 'badram', 'setpci', 'wrmsr', 'module',
             'module2', 'multiboot', 'multiboot2'}
# linha de kernel que abre terminal ou modo de recuperação
LIVRE = re.compile(r'(^| )(init=|rdinit=|systemd\.(unit|run|debug_shell))'
                   r'|(^| )(break|single|emergency|rescue|1|s|S)(=| |$)')
FORA = ('rrfs.selo', 'rrfs.politica')


def _sha(b):
    return hashlib.sha256(b).hexdigest()


def authenticode(d):
    """Resumo que o firmware UEFI mede ao carregar um programa (PE)."""
    pe = struct.unpack_from('<I', d, 0x3c)[0]
    if d[:2] != b'MZ' or d[pe:pe + 4] != b'PE\0\0':
        return None
    nsec = struct.unpack_from('<H', d, pe + 6)[0]
    tam_opt = struct.unpack_from('<H', d, pe + 20)[0]
    opt = pe + 24
    pe32mais = struct.unpack_from('<H', d, opt)[0] == 0x20b
    ck, cd = opt + 64, opt + (112 if pe32mais else 96) + 32
    cab = struct.unpack_from('<I', d, opt + 60)[0]
    cert = struct.unpack_from('<I', d, cd + 4)[0]
    h = hashlib.sha256(d[:ck])
    h.update(d[ck + 4:cd])
    h.update(d[cd + 8:cab])
    total = cab
    secoes = [struct.unpack_from('<II', d, opt + tam_opt + 40 * i + 16)
              for i in range(nsec)]
    for tam, pos in sorted(secoes, key=lambda x: x[1]):
        if tam:
            h.update(d[pos:pos + tam])
            total += tam
    if len(d) > total + cert:
        h.update(d[total:len(d) - cert])
    return h.hexdigest()


def politica(base, pasta='/boot'):
    """O que o próximo boot pode carregar, com o /boot como está agora."""
    p4, p9, p8, nomes = set(base['fixos4']), set(), set(), {'setparams', '['}
    cfgs = []
    for raiz, _, arqs in os.walk(pasta):
        for n in arqs:
            p = os.path.join(raiz, n)
            if os.path.relpath(p, pasta) in FORA or os.path.islink(p):
                continue
            try:
                with open(p, 'rb') as f:
                    d = f.read()
            except OSError:
                continue
            p9.add(_sha(d))
            if d[:2] == b'MZ':
                try:
                    h = authenticode(d)
                    if h:
                        p4.add(h)
                except struct.error:
                    pass
            if n.endswith('.cfg'):
                cfgs.append(d.decode('utf-8', 'replace'))
    for cfg in cfgs:
        for ln in cfg.split('\n'):
            t = ln.split()
            nomes.update(x.strip(';') for x in t)
            nomes.update(x.split('=')[0] + '=' for x in t if '=' in x)
            if not t:
                continue
            args = [x.strip('\'"') for x in t[1:]]
            if t[0] in ('linux', 'linuxefi') and args:
                sem = [x for x in args if not x.startswith('$')]
                for linha in {' '.join(args), ' '.join(sem)}:
                    if LIVRE.search(linha):
                        continue
                    p8.add(_sha(linha.encode()))
                    for v in (linha, 'BOOT_IMAGE=' + linha):
                        for u in (v, v + '\0'):
                            p9.add(_sha(u.encode('utf-16le')))
            elif t[0] in ('initrd', 'initrdefi') and len(args) > 1:
                junto = b''
                for a in args:
                    try:
                        with open(os.path.join(pasta, a.lstrip('/')), 'rb') as f:
                            d = f.read()
                    except OSError:
                        break
                    junto += b'\0' * (-len(junto) % 4) + d
                else:
                    p9.add(_sha(junto))
    return {'pcr': base['pcr'], 'p4': sorted(p4), 'p9': sorted(p9),
            'p8': sorted(p8), 'nomes': sorted(nomes - PERIGOSOS)}


def avaliar(pol, log, pcrs):
    """None = boot aprovado; senão o motivo. pcrs: {'0': hex, ...} vindos da
    assinatura do TPM. O registro (log) vem do boot: só vale o que fecha a
    conta com os PCRs assinados. O código deste trecho também está no cliente
    (desbloqueio_boot.py): mantenha os dois iguais."""
    nomes_pcr = {'0': 'firmware (BIOS)', '2': 'placas/firmware extra',
                 '7': 'Secure Boot'}
    for n, rot in nomes_pcr.items():
        if pcrs.get(n) != pol['pcr'].get(n):
            return 'mudou: ' + rot
    try:
        eventos = ler_eventos(log)[0]
        v = {4: bytes(32), 8: bytes(32), 9: bytes(32)}
        kernel = False
        for pcr, _, dig, ev in eventos:
            if pcr not in v:
                continue
            v[pcr] = hashlib.sha256(v[pcr] + bytes.fromhex(dig)).digest()
            if pcr == 4 and dig not in pol['p4']:
                return 'programa de partida não aprovado'
            if pcr == 9 and dig not in pol['p9']:
                return ('arquivo não aprovado carregado no boot ('
                        + ev[-40:].decode('ascii', 'ignore').strip('\0') + ')')
            if pcr == 8:
                for pre in (b'grub_cmd: ', b'kernel_cmdline: '):
                    if ev.startswith(pre):
                        corpo = ev[len(pre):].rstrip(b'\0')
                        break
                else:
                    return 'comando do GRUB desconhecido'
                if _sha(corpo) != dig:
                    return 'registro do boot adulterado'
                if pre == b'kernel_cmdline: ':
                    if dig not in pol['p8']:
                        return 'parâmetros do kernel não aprovados'
                    kernel = True
                    continue
                t = corpo.split()
                nome = t[0].decode('utf-8', 'replace') if t else ''
                if '=' in nome:          # atribuição: variavel=valor
                    nome = nome.split('=')[0] + '='
                if nome in ('linux', 'linuxefi'):
                    if _sha(corpo[len(t[0]):].lstrip()) not in pol['p8']:
                        return 'parâmetros do kernel não aprovados'
                elif nome not in pol['nomes']:
                    return 'comando do GRUB não aprovado: ' + nome[:30]
        for n in v:
            if v[n].hex() != pcrs.get(str(n)):
                return 'o registro do boot não confere com o TPM'
        if not kernel:
            return 'o boot não registrou o kernel carregado'
    except Exception:
        return 'registro do boot inválido'
    return None


def calibrar(pasta='/boot', log=LOG, pcrs=None):
    """Aprende o que é fixo no firmware e CONFERE o boot atual contra a
    política do /boot atual: se não passar aqui, não passaria no cliente."""
    try:
        with open(log, 'rb') as f:
            dados = f.read()
        eventos = ler_eventos(dados)[0]
    except OSError:
        raise RuntimeError('o TPM não entregou o registro do boot (o servidor '
                           'precisa iniciar em modo UEFI)')
    atuais = pcrs or ler_pcrs()
    base = {'pcr': {n: atuais[n] for n in ('0', '2', '7')},
            'fixos4': sorted({d for p, t, d, _ in eventos
                              if p == 4 and t != 0x80000003})}
    motivo = avaliar(politica(base, pasta), dados, atuais)
    if motivo:
        raise RuntimeError(
            f'o boot atual não passa na conferência do TPM ({motivo}). '
            'REINICIE o servidor e ative de novo')
    return base


def salvar(base, arq):
    fd = os.open(arq, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(base, f)


def carregar(arq):
    try:
        with open(arq) as f:
            base = json.load(f)
        return base if 'fixos4' in base else None
    except (OSError, ValueError):
        return None
