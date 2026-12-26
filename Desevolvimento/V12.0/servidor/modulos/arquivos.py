#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
arquivos.py - RRFS Servidores v4.1
Gerenciador de arquivos do servidor (acesso total, como root).

Eficiência:
  - listar() devolve um HASH da listagem; se o cliente já tem o mesmo
    hash, a resposta é só {"igual": true} (nada é reenviado).
  - download/upload em blocos de 192 KB com offset: o cliente pipeline
    vários blocos ao mesmo tempo e pode RETOMAR depois de queda.
  - pasta -> tar.gz (nível 1) feito no servidor; upload de pasta é arquivo
    a arquivo (caminho relativo), sem arquivo temporário gigante.
Segurança:
  - nada passa por shell; nomes de upload nunca saem da pasta destino;
  - pastas críticas do sistema não podem ser apagadas/movidas/renomeadas.
"""

import os
import io
import time
import json
import stat
import base64
import shutil
import hashlib
import logging
import tarfile
import threading
import uuid

logger = logging.getLogger('RRFS.Arquivos')

TAM_BLOCO = 192 * 1024
MAX_ITENS = 8000
MAX_TEXTO = 1024 * 1024
VALIDADE_SESSAO = 6 * 3600
PROTEGIDAS = {'/', '/bin', '/boot', '/dev', '/etc', '/home', '/lib',
              '/lib32', '/lib64', '/proc', '/root', '/run', '/sbin',
              '/sys', '/usr', '/var', '/opt', '/srv', '/mnt', '/media',
              '/DATA', '/usr/bin', '/usr/lib', '/usr/sbin', '/var/lib',
              '/etc/ssh'}


def _abs(caminho):
    caminho = str(caminho or '/').strip() or '/'
    if '\x00' in caminho:
        raise ValueError('Caminho inválido')
    if not caminho.startswith('/'):
        caminho = '/' + caminho
    return os.path.normpath(caminho)


def _nome_ok(nome):
    nome = str(nome or '')
    if (not nome or nome in ('.', '..') or '/' in nome or '\x00' in nome
            or len(nome.encode()) > 255):
        raise ValueError('Nome inválido')
    return nome


def _unico(destino):
    """Se já existe, devolve 'nome (2).ext' etc."""
    if not os.path.lexists(destino):
        return destino
    base, ext = os.path.splitext(destino)
    n = 2
    while os.path.lexists(f'{base} ({n}){ext}'):
        n += 1
    return f'{base} ({n}){ext}'


class Arquivos:

    def __init__(self, base_dir):
        self.base_dir = base_dir
        self.tmp = os.path.join(base_dir, 'dados', 'tmp_arquivos')
        os.makedirs(self.tmp, mode=0o700, exist_ok=True)
        self._protegidas = set(PROTEGIDAS) | {
            os.path.normpath(base_dir),
            os.path.normpath(os.path.join(base_dir, 'dados'))}
        self._down = {}          # id -> {caminho, fd, tam, tmp, t}
        self._up = {}            # id -> {final, part, fd, tam, sobre, t}
        self._lock = threading.Lock()

    # ── utilidades ────────────────────────────────────────
    def _limpar_sessoes(self):
        agora = time.time()
        with self._lock:
            for tabela in (self._down, self._up):
                for k in [k for k, v in tabela.items()
                          if agora - v['t'] > VALIDADE_SESSAO]:
                    self._fechar(tabela, k, apagar=True)

    def _fechar(self, tabela, k, apagar=False):
        s = tabela.pop(k, None)
        if not s:
            return
        try:
            os.close(s['fd'])
        except OSError:
            pass
        extra = s.get('tmp') if tabela is self._down else (
            s.get('part') if apagar else None)
        if extra:
            try:
                os.remove(extra)
            except OSError:
                pass

    def _proibido(self, caminho):
        return os.path.normpath(caminho) in self._protegidas

    # ── listar ────────────────────────────────────────────
    def listar(self, caminho='/', hash_cliente=''):
        try:
            p = _abs(caminho)
            real = p
            if not os.path.isdir(real):
                return {'sucesso': False,
                        'erro': 'Não é uma pasta ou não existe'}
            itens = []
            with os.scandir(real) as it:
                for e in it:
                    if len(itens) >= MAX_ITENS:
                        break
                    try:
                        st = e.stat(follow_symlinks=False)
                        t = ('l' if stat.S_ISLNK(st.st_mode) else
                             'd' if stat.S_ISDIR(st.st_mode) else 'f')
                        if t == 'l':
                            try:
                                if os.path.isdir(e.path):
                                    t = 'ld'
                            except OSError:
                                pass
                        itens.append({
                            'n': e.name, 't': t,
                            'tam': st.st_size if t == 'f' else 0,
                            'mod': int(st.st_mtime),
                            'perm': stat.filemode(st.st_mode),
                            'uid': st.st_uid})
                    except OSError:
                        itens.append({'n': e.name, 't': '?', 'tam': 0,
                                      'mod': 0, 'perm': '?', 'uid': 0})
            itens.sort(key=lambda x: (x['t'] not in ('d', 'ld'),
                                      x['n'].lower()))
            h = hashlib.sha1(json.dumps(
                [p, itens], sort_keys=True).encode()).hexdigest()[:12]
            if hash_cliente and hash_cliente == h:
                return {'sucesso': True, 'igual': True, 'hash': h,
                        'caminho': p}
            livre = 0
            try:
                st = os.statvfs(real)
                livre = st.f_bavail * st.f_frsize
            except OSError:
                pass
            return {'sucesso': True, 'caminho': p, 'hash': h,
                    'itens': itens, 'livre': livre,
                    'truncado': len(itens) >= MAX_ITENS}
        except PermissionError:
            return {'sucesso': False, 'erro': 'Permissão negada'}
        except Exception as e:
            return {'sucesso': False, 'erro': str(e)}

    # ── operações ─────────────────────────────────────────
    def criar_pasta(self, caminho, nome):
        try:
            d = os.path.join(_abs(caminho), _nome_ok(nome))
            os.makedirs(d, exist_ok=False)
            return {'sucesso': True, 'mensagem': 'Pasta criada'}
        except FileExistsError:
            return {'sucesso': False, 'erro': 'Já existe'}
        except Exception as e:
            return {'sucesso': False, 'erro': str(e)}

    def renomear(self, caminho, novo_nome):
        try:
            p = _abs(caminho)
            if self._proibido(p):
                return {'sucesso': False, 'erro': 'Pasta protegida'}
            dest = os.path.join(os.path.dirname(p), _nome_ok(novo_nome))
            if os.path.lexists(dest):
                return {'sucesso': False, 'erro': 'Já existe esse nome'}
            os.rename(p, dest)
            return {'sucesso': True, 'mensagem': 'Renomeado'}
        except Exception as e:
            return {'sucesso': False, 'erro': str(e)}

    def _para_cada(self, origens, fn):
        ok, erros = 0, []
        for o in origens or []:
            try:
                fn(_abs(o))
                ok += 1
            except Exception as e:
                erros.append(f'{os.path.basename(str(o))}: {e}')
        return {'sucesso': ok > 0 or not erros,
                'mensagem': f'{ok} item(ns) concluído(s)'
                            + (f', {len(erros)} erro(s)' if erros else ''),
                'erros': erros[:10]}

    def copiar(self, origens, destino, sobrescrever=False):
        try:
            dest_dir = _abs(destino)
            if not os.path.isdir(dest_dir):
                return {'sucesso': False, 'erro': 'Destino não é pasta'}
        except Exception as e:
            return {'sucesso': False, 'erro': str(e)}

        def um(p):
            alvo = os.path.join(dest_dir, os.path.basename(p))
            if os.path.normpath(p) == os.path.normpath(alvo) \
                    or not sobrescrever:
                alvo = _unico(alvo)
            if os.path.isdir(p) and not os.path.islink(p):
                if alvo.startswith(p + '/'):
                    raise ValueError('Não é possível copiar para dentro '
                                     'de si mesma')
                shutil.copytree(p, alvo, symlinks=True,
                                dirs_exist_ok=bool(sobrescrever))
            else:
                shutil.copy2(p, alvo, follow_symlinks=False)
        return self._para_cada(origens, um)

    def mover(self, origens, destino, sobrescrever=False):
        try:
            dest_dir = _abs(destino)
            if not os.path.isdir(dest_dir):
                return {'sucesso': False, 'erro': 'Destino não é pasta'}
        except Exception as e:
            return {'sucesso': False, 'erro': str(e)}

        def um(p):
            if self._proibido(p):
                raise ValueError('pasta protegida')
            alvo = os.path.join(dest_dir, os.path.basename(p))
            if os.path.normpath(p) == os.path.normpath(alvo):
                return
            if alvo.startswith(p + '/'):
                raise ValueError('destino dentro da própria pasta')
            if not sobrescrever:
                alvo = _unico(alvo)
            shutil.move(p, alvo)
        return self._para_cada(origens, um)

    def deletar(self, caminhos):
        def um(p):
            if self._proibido(p):
                raise ValueError('pasta protegida do sistema')
            if os.path.isdir(p) and not os.path.islink(p):
                shutil.rmtree(p)
            else:
                os.remove(p)
        return self._para_cada(caminhos, um)

    # ── editor de texto simples ───────────────────────────
    def ler_texto(self, caminho):
        try:
            p = _abs(caminho)
            if os.path.getsize(p) > MAX_TEXTO:
                return {'sucesso': False,
                        'erro': 'Arquivo grande demais (máx. 1 MB)'}
            with open(p, 'rb') as f:
                bruto = f.read()
            if b'\x00' in bruto:
                return {'sucesso': False, 'erro': 'Arquivo binário'}
            return {'sucesso': True,
                    'texto': bruto.decode('utf-8', errors='replace')}
        except Exception as e:
            return {'sucesso': False, 'erro': str(e)}

    def salvar_texto(self, caminho, texto):
        try:
            p = _abs(caminho)
            dados = str(texto).encode('utf-8')
            if len(dados) > MAX_TEXTO:
                return {'sucesso': False, 'erro': 'Texto grande demais'}
            modo = None
            if os.path.exists(p):
                modo = stat.S_IMODE(os.stat(p).st_mode)
            tmp = p + '.rrfs.tmp'
            with open(tmp, 'wb') as f:
                f.write(dados)
            if modo is not None:
                os.chmod(tmp, modo)
            os.replace(tmp, p)
            return {'sucesso': True, 'mensagem': 'Arquivo salvo'}
        except Exception as e:
            return {'sucesso': False, 'erro': str(e)}

    # ── download ──────────────────────────────────────────
    def baixar_preparar(self, caminho):
        self._limpar_sessoes()
        try:
            p = _abs(caminho)
            tmp = None
            if os.path.isdir(p):
                nome = os.path.basename(p) or 'raiz'
                tmp = os.path.join(self.tmp, f'dl-{uuid.uuid4().hex}.tgz')
                with tarfile.open(tmp, 'w:gz', compresslevel=1) as tf:
                    tf.add(p, arcname=nome)
                abrir, nome_final = tmp, nome + '.tar.gz'
            elif os.path.isfile(p):
                abrir, nome_final = p, os.path.basename(p)
            else:
                return {'sucesso': False, 'erro': 'Não encontrado'}
            fd = os.open(abrir, os.O_RDONLY)
            tam = os.fstat(fd).st_size
            sid = uuid.uuid4().hex[:16]
            with self._lock:
                self._down[sid] = {'fd': fd, 'tam': tam, 'tmp': tmp,
                                   't': time.time()}
            return {'sucesso': True, 'id': sid, 'nome': nome_final,
                    'tamanho': tam, 'pasta': tmp is not None,
                    'bloco': TAM_BLOCO}
        except PermissionError:
            return {'sucesso': False, 'erro': 'Permissão negada'}
        except Exception as e:
            logger.error(f"baixar_preparar: {e}")
            return {'sucesso': False, 'erro': str(e)}

    def baixar_bloco(self, sid, offset):
        s = self._down.get(str(sid))
        if not s:
            return {'sucesso': False, 'erro': 'Sessão expirada'}
        try:
            off = max(0, int(offset))
            dados = os.pread(s['fd'], TAM_BLOCO, off)
            s['t'] = time.time()
            return {'sucesso': True, 'off': off,
                    'dados': base64.b64encode(dados).decode('ascii'),
                    'fim': off + len(dados) >= s['tam']}
        except Exception as e:
            return {'sucesso': False, 'erro': str(e)}

    def baixar_fim(self, sid):
        with self._lock:
            self._fechar(self._down, str(sid))
        return {'sucesso': True}

    # ── upload ────────────────────────────────────────────
    def enviar_iniciar(self, destino, nome_rel, tamanho, sobrescrever=False):
        """nome_rel pode ter subpastas ('fotos/2024/a.jpg')."""
        self._limpar_sessoes()
        try:
            base = _abs(destino)
            partes = [x for x in str(nome_rel).replace('\\', '/').split('/')
                      if x not in ('', '.')]
            if not partes or '..' in partes:
                return {'sucesso': False, 'erro': 'Nome inválido'}
            for x in partes:
                _nome_ok(x)
            final = os.path.join(base, *partes)
            os.makedirs(os.path.dirname(final), exist_ok=True)
            if os.path.isdir(final):
                return {'sucesso': False, 'erro': 'Existe uma pasta com '
                                                  'esse nome'}
            sid = uuid.uuid4().hex[:16]
            part = os.path.join(os.path.dirname(final),
                                f'.rrfs-envio-{sid}.part')
            fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            with self._lock:
                self._up[sid] = {'final': final, 'part': part, 'fd': fd,
                                 'tam': int(tamanho), 'sobre': bool(
                                     sobrescrever), 't': time.time()}
            return {'sucesso': True, 'id': sid, 'bloco': TAM_BLOCO}
        except Exception as e:
            return {'sucesso': False, 'erro': str(e)}

    def enviar_bloco(self, sid, offset, dados):
        s = self._up.get(str(sid))
        if not s:
            return {'sucesso': False, 'erro': 'Sessão expirada'}
        try:
            bruto = base64.b64decode(dados)
            if len(bruto) > TAM_BLOCO * 2:
                return {'sucesso': False, 'erro': 'Bloco grande demais'}
            os.pwrite(s['fd'], bruto, max(0, int(offset)))
            s['t'] = time.time()
            return {'sucesso': True}
        except Exception as e:
            return {'sucesso': False, 'erro': str(e)}

    def enviar_fim(self, sid):
        s = self._up.get(str(sid))
        if not s:
            return {'sucesso': False, 'erro': 'Sessão expirada'}
        try:
            os.fsync(s['fd'])
            tam = os.fstat(s['fd']).st_size
            if tam != s['tam']:
                self._fechar(self._up, str(sid), apagar=True)
                return {'sucesso': False,
                        'erro': f"Tamanho incorreto ({tam} de {s['tam']})"}
            final = s['final'] if s['sobre'] else _unico(s['final'])
            os.replace(s['part'], final)
            with self._lock:
                self._fechar(self._up, str(sid))
            return {'sucesso': True, 'caminho': final}
        except Exception as e:
            return {'sucesso': False, 'erro': str(e)}

    def enviar_cancelar(self, sid):
        with self._lock:
            self._fechar(self._up, str(sid), apagar=True)
        return {'sucesso': True}
