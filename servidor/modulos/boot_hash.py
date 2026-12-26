#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""boot_hash.py - resumo (hash) do /boot e lista do que é APROVADO.

A referência só muda quando quem alterou o /boot foi: o apt/dpkg, o próprio
RRFS ou o administrador (com a senha do LUKS). Qualquer outra alteração fica
'não autorizada' e o cliente não envia a senha no próximo boot.

Junto do resumo aprovado vai um SELO (/boot/rrfs.selo), assinado com uma chave
que só existe no disco criptografado e no cliente. Assim o cliente reconhece uma
atualização legítima mesmo que estivesse desligado quando ela aconteceu.

O programa de boot calcula o MESMO resumo (ver resumo() no código C).
Roda sozinho (ganchos do dpkg): só usa a biblioteca padrão."""
import contextlib
import fcntl
import hashlib
import os
import stat
import sys
import time
import json
import zlib

ARQ = '/etc/rrfs-luks/boot.aprovado'
PASTA = '/boot'
ESTADO = '/run/rrfs-boot.estado'      # alterações do sistema em andamento
PENDENTE = '/etc/rrfs-luks/boot.pendente'    # sobra se uma for interrompida
VALIDADE_APT = 4 * 3600
CHAVE = '/etc/rrfs-luks/boot.chave'
GANCHO = '/etc/apt/apt.conf.d/99rrfs-boot'
SELO = 'rrfs.selo'
POLITICA = 'rrfs.politica'       # só com TPM: o que o boot pode carregar
FORA = (b'grub/grubenv', os.fsencode(SELO),
        os.fsencode(POLITICA))   # mudam sem ser adulteração


def _arquivos(pasta=None):
    """{nome relativo: resumo} do /boot, sem os que mudam sozinhos."""
    pasta = os.fsencode(pasta or PASTA)
    lista = {}
    for raiz, _, nomes in os.walk(pasta):
        for n in nomes:
            p = os.path.join(raiz, n)
            rel = os.path.relpath(p, pasta)
            if rel not in FORA and stat.S_ISREG(os.lstat(p).st_mode):
                h = hashlib.sha256()
                with open(p, 'rb') as f:
                    for b in iter(lambda: f.read(1 << 20), b''):
                        h.update(b)
                lista[rel] = h.digest()
    return lista


def _total(lista):
    total = hashlib.sha256()
    for rel in sorted(lista):
        total.update(rel + b'\0' + lista[rel])
    return total.hexdigest()


def resumo(pasta=None):
    return _total(_arquivos(pasta))


def _registro():
    try:
        with open(ARQ) as f:
            h, n = (f.read().split() + ['0'])[:2]
        return h, int(n)
    except (OSError, ValueError):
        return '', 0


def aprovado():
    return _registro()[0]


def numero():
    """Número do selo atual (só cresce: selo antigo não vale de novo)."""
    return _registro()[1]


def selar(chave, n, h):
    n = n.to_bytes(8, 'big')
    return n + hashlib.blake2b(n + bytes.fromhex(h), key=chave,
                               digest_size=32).digest()


def confere():
    """True se o /boot é o aprovado (ou se não há referência)."""
    ref = aprovado()
    return not ref or resumo() == ref


def politica():
    """Política do TPM para o /boot atual, ou None sem TPM."""
    try:
        from modulos import tpm_medido as tm
    except ImportError:
        import tpm_medido as tm
    base = tm.carregar(os.path.join(os.path.dirname(ARQ), 'tpm.json'))
    return tm.politica(base, PASTA) if base else None


def _gravar(nome, dados):
    with open(os.path.join(PASTA, nome), 'wb') as f:
        f.write(dados)
        f.flush()
        os.fsync(f.fileno())


def aprovar():
    os.makedirs(os.path.dirname(ARQ), mode=0o700, exist_ok=True)
    lista = _arquivos()
    h, n = _total(lista), max(int(time.time()), numero() + 1)
    with open(ARQ + '.lista', 'w') as f:        # para dizer O QUE mudou
        json.dump({os.fsdecode(k): v.hex() for k, v in lista.items()}, f)
    fd = os.open(ARQ + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(f'{h} {n}')
    os.replace(ARQ + '.tmp', ARQ)
    try:
        with open(CHAVE, 'rb') as f:
            chave = f.read()
    except OSError:
        return
    _gravar(SELO, selar(chave, n, h))
    pol = politica()
    if pol:
        corpo = n.to_bytes(8, 'big') + zlib.compress(json.dumps(pol).encode(), 9)
        _gravar(POLITICA, hashlib.blake2b(corpo, key=chave,
                                          digest_size=32).digest() + corpo)


def mudancas():
    """Arquivos diferentes dos aprovados, para o administrador julgar."""
    try:
        with open(ARQ + '.lista') as f:
            antes = json.load(f)
    except (OSError, ValueError):
        return []
    agora = {os.fsdecode(k): v.hex() for k, v in _arquivos().items()}
    return [f"{n} ({'novo' if n not in antes else 'apagado' if n not in agora else 'alterado'})"
            for n in sorted(set(antes) | set(agora))
            if antes.get(n) != agora.get(n)]


# ── alterações feitas pelo próprio sistema ──
# Várias podem se cruzar (rede Wi-Fi nova, apt, proteção física...). A
# integridade é conferida quando a PRIMEIRA começa; as que entram no meio
# aproveitam essa conferência, e cada uma aprova o resultado ao terminar.

@contextlib.contextmanager
def _trava():
    fd = os.open(ESTADO + '.lock', os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _ler_estado():
    """Só as alterações ainda vivas: processo existente e dentro do prazo."""
    try:
        with open(ESTADO) as f:
            e = json.load(f)
        ops = {t: (pid, ate) for t, (pid, ate) in e['ops'].items()
               if time.time() < ate and (not pid or os.path.exists(f'/proc/{pid}'))}
        return {'ok': bool(e['ok']), 'ops': ops}
    except (OSError, ValueError, KeyError, TypeError):
        return {'ok': False, 'ops': {}}


def _gravar_estado(e):
    fd = os.open(ESTADO + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(e, f)
    os.replace(ESTADO + '.tmp', ESTADO)


def _comecar(token, pid, validade):
    with _trava():
        e = _ler_estado()
        e['ops'].pop(token, None)
        if not e['ops']:
            e['ok'] = bool(aprovado()) and confere()
            if e['ok']:
                open(PENDENTE, 'w').close()
        e['ops'][token] = (pid, time.time() + validade)
        _gravar_estado(e)


def _terminar(token):
    with _trava():
        e = _ler_estado()
        if token not in e['ops']:
            return
        if e['ok']:
            aprovar()
        del e['ops'][token]
        _gravar_estado(e)
        if not e['ops']:
            with contextlib.suppress(OSError):
                os.remove(PENDENTE)


def em_andamento():
    return bool(_ler_estado()['ops'])


def interrompida():
    """Uma alteração do sistema começou e não terminou (queda de energia)."""
    return os.path.exists(PENDENTE) and not em_andamento()


def status():
    """'ok', 'atualizando' (o próprio sistema está mexendo) ou 'alterado'."""
    if confere():
        return 'ok'
    if em_andamento():
        return 'atualizando'
    return 'ok' if confere() else 'alterado'     # terminou durante a leitura?


@contextlib.contextmanager
def autorizada():
    """Alteração feita pelo próprio RRFS: aprova o resultado, mas só se o
    /boot estava íntegro antes."""
    if not aprovado():
        yield
        return
    token = f'{os.getpid()}-{os.urandom(8).hex()}'
    _comecar(token, os.getpid(), 24 * 3600)
    try:
        yield
    finally:
        _terminar(token)


def instalar_gancho():
    eu = os.path.abspath(__file__)
    with open(GANCHO, 'w') as f:
        for quando, arg in (('Pre', 'antes'), ('Post', 'depois')):
            f.write(f'DPkg::{quando}-Invoke {{ "/usr/bin/python3 {eu} {arg} '
                    '|| true"; };\n')


def remover():
    for p in (ARQ, ARQ + '.lista', CHAVE, GANCHO, ESTADO, PENDENTE,
              os.path.join(PASTA, SELO),
              os.path.join(PASTA, POLITICA)):
        with contextlib.suppress(OSError):
            os.remove(p)


if __name__ == '__main__':
    # ganchos do apt: DPkg::Pre-Invoke e Post-Invoke
    if sys.argv[1:] == ['antes'] and aprovado():
        _comecar('apt', 0, VALIDADE_APT)
    elif sys.argv[1:] == ['depois'] and aprovado():
        _terminar('apt')
