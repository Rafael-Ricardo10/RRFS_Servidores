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
import hashlib
import os
import stat
import sys
import time
import json
import zlib

ARQ = '/etc/rrfs-luks/boot.aprovado'
PASTA = '/boot'
MARCA = '/run/rrfs-boot-ok'
CHAVE = '/etc/rrfs-luks/boot.chave'
GANCHO = '/etc/apt/apt.conf.d/99rrfs-boot'
SELO = 'rrfs.selo'
POLITICA = 'rrfs.politica'       # só com TPM: o que o boot pode carregar
FORA = (b'grub/grubenv', os.fsencode(SELO),
        os.fsencode(POLITICA))   # mudam sem ser adulteração


def resumo(pasta=None):
    pasta = os.fsencode(pasta or PASTA)
    lista = []
    for raiz, _, nomes in os.walk(pasta):
        for n in nomes:
            p = os.path.join(raiz, n)
            rel = os.path.relpath(p, pasta)
            if rel not in FORA and stat.S_ISREG(os.lstat(p).st_mode):
                lista.append((rel, p))
    total = hashlib.sha256()
    for rel, p in sorted(lista):
        h = hashlib.sha256()
        with open(p, 'rb') as f:
            for b in iter(lambda: f.read(1 << 20), b''):
                h.update(b)
        total.update(rel + b'\0' + h.digest())
    return total.hexdigest()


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
    h, n = resumo(), max(int(time.time()), numero() + 1)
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


@contextlib.contextmanager
def autorizada():
    """Alteração feita pelo próprio RRFS: aprova o resultado, mas só se o
    /boot já estava íntegro antes."""
    antes = bool(aprovado()) and confere()
    try:
        yield
    finally:
        if antes:
            aprovar()


def instalar_gancho():
    eu = os.path.abspath(__file__)
    with open(GANCHO, 'w') as f:
        for quando, arg in (('Pre', 'antes'), ('Post', 'depois')):
            f.write(f'DPkg::{quando}-Invoke {{ "/usr/bin/python3 {eu} {arg} '
                    '|| true"; };\n')


def remover():
    for p in (ARQ, CHAVE, GANCHO, MARCA, os.path.join(PASTA, SELO),
              os.path.join(PASTA, POLITICA)):
        with contextlib.suppress(OSError):
            os.remove(p)


if __name__ == '__main__':
    if sys.argv[1:] == ['antes']:
        with contextlib.suppress(OSError):
            os.remove(MARCA)
        if aprovado() and confere():
            open(MARCA, 'w').close()
    elif sys.argv[1:] == ['depois'] and os.path.exists(MARCA):
        aprovar()
        os.remove(MARCA)
