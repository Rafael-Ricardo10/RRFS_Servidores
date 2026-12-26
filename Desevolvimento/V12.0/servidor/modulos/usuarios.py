#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""usuarios.py - usuários do Debian administrados pelo cliente RRFS.
Nada passa por shell e senhas vão por stdin (nunca para log ou linha de
comando)."""
import grp
import os
import pwd
import re
import logging
import subprocess

logger = logging.getLogger('RRFS.Usuarios')

RE_NOME = re.compile(r'^[a-z_][a-z0-9_-]{0,30}$')
MIN_SENHA = 10
SEM_LOGIN = '/usr/sbin/nologin'
MODOS_PASTA = {'700': 0o700, '750': 0o750, '755': 0o755}

# grupo -> (título, explicação)
GRUPOS = {
    'sudo': ('Administrador (sudo)', 'Pode fazer TUDO no servidor como root, '
             'digitando a própria senha. Dê só a quem você confia '
             'totalmente.'),
    'adm': ('Ler logs', 'Lê os registros do sistema em /var/log. Não altera '
            'nada.'),
    'systemd-journal': ('Ler o journal', 'Vê os logs de todos os serviços '
                        '(journalctl).'),
    'netdev': ('Gerenciar rede', 'Pode mudar conexões de rede e Wi-Fi. '
               'Poderia tirar o servidor do ar.'),
    'plugdev': ('Dispositivos removíveis', 'Pode montar pen drives e HDs '
                'externos.'),
    'cdrom': ('CD/DVD', 'Acesso à unidade de CD/DVD.'),
    'audio': ('Áudio', 'Acesso à placa de som.'),
    'video': ('Vídeo', 'Acesso à placa de vídeo e câmeras.'),
    'docker': ('Docker (equivale a root)', 'Quem controla o Docker consegue '
               'virar root. Trate como sudo.'),
}
ADMINS = ('sudo', 'docker')


def _run(args, entrada=None):
    try:
        r = subprocess.run(args, input=entrada, capture_output=True,
                           text=True, timeout=120)
        return r.returncode, r.stdout, r.stderr.strip()
    except Exception as e:
        return -1, '', str(e)


def _ok(msg):
    return {'sucesso': True, 'mensagem': msg}


def _erro(msg):
    return {'sucesso': False, 'erro': msg}


def _sombra():
    """nome -> True se a conta NÃO aceita senha ou está expirada."""
    res = {}
    try:
        with open('/etc/shadow', encoding='utf-8') as f:
            for ln in f:
                p = ln.rstrip('\n').split(':')
                if len(p) >= 8:
                    res[p[0]] = p[1].startswith(('!', '*')) or p[7] == '1'
    except OSError:
        pass
    return res


def _pessoas():
    """root e as contas de pessoas (UID 1000 a 59999)."""
    return [u for u in pwd.getpwall()
            if u.pw_uid == 0 and u.pw_name == 'root'
            or 1000 <= u.pw_uid < 60000]


def _grupos_de(u):
    return {g.gr_name for g in grp.getgrall()
            if u.pw_name in g.gr_mem or g.gr_gid == u.pw_gid}


def _senha_ruim(nome, senha):
    if not isinstance(senha, str) or len(senha) < MIN_SENHA:
        return f'A senha precisa ter ao menos {MIN_SENHA} caracteres.'
    if any(c in senha for c in '\r\n\0'):
        return 'A senha tem caracteres inválidos.'
    if senha.lower() == nome.lower():
        return 'A senha não pode ser igual ao nome.'
    return ''


class Usuarios:

    def listar(self):
        travadas = _sombra()
        lista = []
        for u in _pessoas():
            try:
                modo = format(os.stat(u.pw_dir).st_mode & 0o777, 'o')
            except OSError:
                modo = ''
            lista.append({
                'nome': u.pw_name, 'uid': u.pw_uid, 'pasta': u.pw_dir,
                'modo': modo, 'root': u.pw_uid == 0,
                'bloqueado': travadas.get(u.pw_name, False),
                'login': not u.pw_shell.endswith(('nologin', 'false')),
                'grupos': sorted(_grupos_de(u) & set(GRUPOS))})
        existentes = {g.gr_name for g in grp.getgrall()}
        return {'usuarios': sorted(lista, key=lambda x: (not x['root'],
                                                        x['nome'])),
                'grupos': [{'id': g, 'titulo': t, 'texto': x}
                           for g, (t, x) in GRUPOS.items()
                           if g in existentes],
                'sudo_instalado': 'sudo' in existentes}

    def _alvo(self, nome, permitir_root=False):
        u = next((x for x in _pessoas() if x.pw_name == nome), None)
        if not u:
            return None, _erro('Usuário não encontrado (contas de sistema '
                               'não podem ser alteradas).')
        if u.pw_uid == 0 and not permitir_root:
            return None, _erro('No root só é permitido trocar a senha.')
        return u, None

    def _sobra_admin(self, sem):
        """Depois de tirar 'sem', ainda existe quem administre no local?"""
        travadas = _sombra()
        return any(u.pw_name != sem and not travadas.get(u.pw_name)
                   and (u.pw_uid == 0 or 'sudo' in _grupos_de(u))
                   for u in _pessoas())

    def criar(self, nome, senha, sudo=False):
        nome = str(nome or '')
        if not RE_NOME.match(nome):
            return _erro('Nome inválido: comece com letra minúscula; use '
                         'letras, números, - e _.')
        ruim = _senha_ruim(nome, senha)
        if ruim:
            return _erro(ruim)
        try:
            pwd.getpwnam(nome)
            return _erro('Esse nome já existe.')
        except KeyError:
            pass
        rc, _, err = _run(['useradd', '-m', '-s', '/bin/bash', nome])
        if rc:
            return _erro('useradd: ' + err[-200:])
        rc, _, err = _run(['chpasswd'], f'{nome}:{senha}\n')
        if rc:
            _run(['userdel', '-r', nome])
            return _erro('A senha foi recusada: ' + err[-200:])
        try:
            os.chmod(pwd.getpwnam(nome).pw_dir, 0o700)
        except OSError:
            pass
        logger.error(f'AUDITORIA: usuário criado: {nome}')
        if sudo:
            r = self.grupo(nome, 'sudo', True)
            if not r['sucesso']:
                return _erro('Usuário criado, mas sem sudo: ' + r['erro'])
        return _ok(f'Usuário {nome} criado.')

    def senha(self, nome, senha):
        u, erro = self._alvo(nome, permitir_root=True)
        if erro:
            return erro
        ruim = _senha_ruim(nome, senha)
        if ruim:
            return _erro(ruim)
        rc, _, err = _run(['chpasswd'], f'{u.pw_name}:{senha}\n')
        if rc:
            return _erro('chpasswd: ' + err[-200:])
        logger.error(f'AUDITORIA: senha alterada: {nome}')
        return _ok(f'Senha de {nome} alterada.')

    def remover(self, nome, apagar_pasta=False):
        u, erro = self._alvo(nome)
        if erro:
            return erro
        if not self._sobra_admin(nome):
            return _erro('É o último administrador; crie outro antes.')
        _run(['pkill', '-KILL', '-u', str(u.pw_uid)])
        rc, _, err = _run(['userdel'] + (['-r'] if apagar_pasta else [])
                          + [nome])
        if rc not in (0, 12):      # 12: não apagou toda a pasta
            return _erro('userdel: ' + err[-200:])
        logger.error(f'AUDITORIA: usuário removido: {nome}')
        return _ok(f'Usuário {nome} removido.')

    def grupo(self, nome, grupo, ativo):
        u, erro = self._alvo(nome)
        if erro:
            return erro
        if grupo not in GRUPOS:
            return _erro('Permissão desconhecida.')
        if grupo == 'sudo' and not ativo and not self._sobra_admin(nome):
            return _erro('É o último administrador; crie outro antes.')
        rc, _, err = _run(['gpasswd', '-a' if ativo else '-d', nome, grupo])
        if rc:
            return _erro(err[-200:] or 'Falhou')
        logger.error(f'AUDITORIA: {nome} {"+" if ativo else "-"}{grupo}')
        extra = ' Vale no próximo login.'
        return _ok(f'{GRUPOS[grupo][0]}: '
                   f'{"dado" if ativo else "retirado"}.{extra}')

    def bloquear(self, nome, bloquear):
        u, erro = self._alvo(nome)
        if erro:
            return erro
        if bloquear and not self._sobra_admin(nome):
            return _erro('É o último administrador; crie outro antes.')
        rc, _, err = _run(['usermod', '-L', '-e', '1', nome] if bloquear
                          else ['usermod', '-U', '-e', '', nome])
        if rc:
            return _erro('usermod: ' + err[-200:])
        if bloquear:
            _run(['pkill', '-KILL', '-u', str(u.pw_uid)])
        logger.error(f'AUDITORIA: {nome} '
                     f'{"bloqueado" if bloquear else "liberado"}')
        return _ok(f'{nome} {"bloqueado" if bloquear else "liberado"}.')

    def pasta(self, nome, modo):
        u, erro = self._alvo(nome)
        if erro:
            return erro
        if modo not in MODOS_PASTA:
            return _erro('Modo inválido.')
        if not u.pw_dir.startswith('/home/'):
            return _erro('Só pastas dentro de /home.')
        try:
            fd = os.open(u.pw_dir,
                         os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fchmod(fd, MODOS_PASTA[modo])
            finally:
                os.close(fd)
        except OSError as e:
            return _erro(str(e))
        return _ok(f'Permissão da pasta de {nome}: {modo}.')
