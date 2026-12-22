# -*- coding: utf-8 -*-
"""disco_remoto.py - desbloqueio do LUKS à distância por Tox. O administrador
libera pelo cliente; com a liberação automática, o cliente guarda uma chave
própria (slot 5), nunca a senha."""
import os
import re
import json
import shutil
import socket
import hashlib

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from modulos import disco_luks as dl

D = dl.CFG_DIR
HOOK = '/etc/initramfs-tools/hooks/rrfs-remoto'
UMASK = '/etc/initramfs-tools/conf.d/rrfs-umask'
SLOT = 5
ARQS = ('remoto.sh', 'rrfs-boot', 'boot.conf', 'wpa.conf', 'modulos')

FONTE_C = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sodium.h>
#include <tox/tox.h>

static unsigned char l2[32], cli_l2[32], eph_sk[32], eph_pk[32], pedido[129];
static int pronto = 0;

static void hex(const char *h, unsigned char *out) {
    if (sodium_hex2bin(out, 32, h, strlen(h), NULL, NULL, NULL)) exit(2);
}
static void chave_dh(unsigned char *k, const unsigned char *sk, const unsigned char *pk) {
    unsigned char s[32];
    if (crypto_scalarmult(s, sk, pk)) exit(2);
    crypto_generichash(k, 32, s, 32, NULL, 0);
    sodium_memzero(s, 32);
}
static void recebido(Tox *t, uint32_t f, const uint8_t *d, size_t n, void *u) {
    unsigned char k[32], nonce[12] = {0}, claro[258];
    unsigned long long tam = 0;
    (void)u;
    if (pronto || n != 1 + 258 + 16 || d[0] != 161) return;
    chave_dh(k, eph_sk, cli_l2);
    if (crypto_aead_chacha20poly1305_ietf_decrypt(claro, &tam, NULL, d + 1, n - 1,
            eph_pk, 32, nonce, k) || tam != 258) return;
    size_t len = ((size_t)claro[0] << 8) | claro[1];
    if (len < 1 || len > 256) return;
    fwrite(claro + 2, 1, len, stdout);
    fflush(stdout);
    sodium_memzero(claro, sizeof claro);
    uint8_t ok = 162;
    tox_friend_send_lossless_packet(t, f, &ok, 1, NULL);
    pronto = 1;
}
/* o Tox só enxerga a LAN se a rede já existir quando ele é criado */
static int tem_rede(void) {
    struct ifaddrs *l, *i;
    int ok = 0;
    if (getifaddrs(&l)) return 0;
    for (i = l; i; i = i->ifa_next)
        if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET
                && !(i->ifa_flags & IFF_LOOPBACK)) ok = 1;
    freeifaddrs(l);
    return ok;
}
static const char *nome(int c) {
    return c == TOX_CONNECTION_UDP ? "UDP" : c == TOX_CONNECTION_TCP ? "TCP" : "SEM CONEXAO";
}
static void juntar(crypto_generichash_state *h, const char *arq) {
    char b[256] = {0};
    FILE *f = fopen(arq, "r");
    if (f) { if (!fgets(b, sizeof b, f)) b[0] = 0; fclose(f); }
    crypto_generichash_update(h, (unsigned char *)b, strlen(b) + 1);
}
static int filtro(const struct dirent *d) { return d->d_name[0] != '.'; }
/* processador e dispositivos PCI (chipset e placas) */
static void id_chips(crypto_generichash_state *h) {
    char ln[256], p[600];
    FILE *f = fopen("/proc/cpuinfo", "r");
    while (f && fgets(ln, sizeof ln, f))
        if (!strncmp(ln, "model name", 10)) {
            crypto_generichash_update(h, (unsigned char *)ln, strlen(ln));
            break;
        }
    if (f) fclose(f);
    struct dirent **l;
    int n = scandir("/sys/bus/pci/devices", &l, NULL, alphasort);
    for (int i = 0; i < n; i++) {
        if (l[i]->d_name[0] != '.') {
            crypto_generichash_update(h, (unsigned char *)l[i]->d_name, strlen(l[i]->d_name) + 1);
            snprintf(p, sizeof p, "/sys/bus/pci/devices/%s/vendor", l[i]->d_name);
            juntar(h, p);
            snprintf(p, sizeof p, "/sys/bus/pci/devices/%s/device", l[i]->d_name);
            juntar(h, p);
        }
        free(l[i]);
    }
    if (n >= 0) free(l);
}
/* placa (DMI), processador, PCI e MACs das placas de rede por cabo */
static void id_hardware(unsigned char *out) {
    static const char *dmi[] = {"product_uuid", "product_serial", "board_serial",
                                "board_name", "sys_vendor", "product_name"};
    crypto_generichash_state h;
    struct dirent **l;
    char p[600];
    crypto_generichash_init(&h, NULL, 0, 32);
    for (int i = 0; i < 6; i++) {
        snprintf(p, sizeof p, "/sys/class/dmi/id/%s", dmi[i]);
        juntar(&h, p);
    }
    id_chips(&h);
    int n = scandir("/sys/class/net", &l, filtro, alphasort);
    for (int i = 0; i < n; i++) {
        snprintf(p, sizeof p, "/sys/class/net/%s/wireless", l[i]->d_name);
        int sem_fio = !access(p, F_OK);
        snprintf(p, sizeof p, "/sys/class/net/%s/device", l[i]->d_name);
        if (!sem_fio && !access(p, F_OK)) {
            snprintf(p, sizeof p, "/sys/class/net/%s/address", l[i]->d_name);
            juntar(&h, p);
        }
        free(l[i]);
    }
    if (n >= 0) free(l);
    crypto_generichash_final(&h, out, 32);
}
/* MAC do roteador (gateway padrão); zeros se desconhecido */
static void id_rede(unsigned char *out) {
    char ln[256], ifc[64], ip[64], mac[64];
    unsigned long dest, gw = 0, g;
    memset(out, 0, 32);
    FILE *f = fopen("/proc/net/route", "r");
    if (!f) return;
    while (fgets(ln, sizeof ln, f))
        if (sscanf(ln, "%63s %lx %lx", ifc, &dest, &g) == 3 && !dest && g) { gw = g; break; }
    fclose(f);
    if (!gw || !(f = fopen("/proc/net/arp", "r"))) return;
    unsigned char *o = (unsigned char *)&gw;
    char alvo[20];
    snprintf(alvo, sizeof alvo, "%u.%u.%u.%u", o[0], o[1], o[2], o[3]);
    while (fgets(ln, sizeof ln, f))
        if (sscanf(ln, "%63s %*s %*s %63s", ip, mac) == 2 && !strcmp(ip, alvo)
                && strcmp(mac, "00:00:00:00:00:00")) {
            crypto_generichash(out, 32, (unsigned char *)mac, strlen(mac), NULL, 0);
            break;
        }
    fclose(f);
}
int main(int argc, char **argv) {
    char linha[512], a[128], b[128], c[128], e[128];
    unsigned char tox_sk[32], cli_tox[32], k[32];
    struct { char ip[64]; int udp, tcp; unsigned char pk[32]; } nos[64];
    int nn = 0, vistos = 0;
    if (argc != 2 || sodium_init() < 0) return 2;
    if (!strcmp(argv[1], "--id")) {
        unsigned char id[64];
        char x[129];
        id_hardware(id); id_rede(id + 32);
        puts(sodium_bin2hex(x, sizeof x, id, 64));
        return 0;
    }
    FILE *fp = fopen(argv[1], "r");
    if (!fp) return 2;
    while (fgets(linha, sizeof linha, fp)) {
        int n = sscanf(linha, "%127s %127s %127s %127s %127s", a, b, c, e, linha);
        if (n == 2 && !strcmp(a, "tox_sk")) { hex(b, tox_sk); vistos |= 1; }
        else if (n == 2 && !strcmp(a, "l2_sk")) { hex(b, l2); vistos |= 2; }
        else if (n == 2 && !strcmp(a, "cli_tox")) { hex(b, cli_tox); vistos |= 4; }
        else if (n == 2 && !strcmp(a, "cli_l2")) { hex(b, cli_l2); vistos |= 8; }
        else if (n == 5 && !strcmp(a, "no") && nn < 64) {
            snprintf(nos[nn].ip, 64, "%s", b);
            nos[nn].udp = atoi(c); nos[nn].tcp = atoi(e);
            hex(linha, nos[nn].pk); nn++;
        }
    }
    fclose(fp);
    if (vistos != 15) return 2;
    crypto_box_keypair(eph_pk, eph_sk);
    pedido[0] = 160;
    memcpy(pedido + 1, eph_pk, 32);
    chave_dh(k, l2, cli_l2);

    struct Tox_Options *o = tox_options_new(NULL);
    tox_options_set_ipv6_enabled(o, false);   /* só IPv4 */
    tox_options_set_savedata_type(o, TOX_SAVEDATA_TYPE_SECRET_KEY);
    tox_options_set_savedata_data(o, tox_sk, 32);
    fprintf(stderr, "RRFS: %d nos Tox; aguardando a rede...\n", nn);
    while (!tem_rede()) sleep(1);
    Tox *t = NULL;
    uint32_t amigo = 0;
    time_t boot = 0, envio = 0, aviso = 0, online = 0;
    while (!pronto) {
        time_t agora = time(NULL);
        /* 90 s sem rede Tox: recria o nó */
        if (t && agora - online > 90) { tox_kill(t); t = NULL; }
        if (!t) {
            t = tox_new(o, NULL);
            if (!t) { fprintf(stderr, "RRFS: falha ao iniciar o Tox\n"); sleep(5); continue; }
            tox_callback_friend_lossless_packet(t, recebido);
            amigo = tox_friend_add_norequest(t, cli_tox, NULL);
            online = agora; boot = 0;
        }
        int rede = tox_self_get_connection_status(t);
        if (rede) online = agora;
        if (agora - aviso >= 15) {
            fprintf(stderr, "\nRRFS: rede Tox: %s | cliente: %s\n", nome(rede),
                    tox_friend_get_connection_status(t, amigo, NULL) ? "CONECTADO" : "procurando");
            aviso = agora;
        }
        /* a rede (Wi-Fi) pode subir depois: repete o bootstrap */
        if (agora - boot >= 15 || agora < boot) {
            for (int i = 0; i < nn; i++) {
                tox_bootstrap(t, nos[i].ip, nos[i].udp, nos[i].pk, NULL);
                tox_add_tcp_relay(t, nos[i].ip, nos[i].tcp, nos[i].pk, NULL);
            }
            boot = agora;
        }
        if (agora != envio && agora % 3 == 0) {
            /* [160][efêmera][hardware][rede][autenticação] */
            memcpy(pedido + 1, eph_pk, 32);
            id_hardware(pedido + 33); id_rede(pedido + 65);
            crypto_generichash(pedido + 97, 32, pedido + 1, 96, k, 32);
            tox_friend_send_lossless_packet(t, amigo, pedido, sizeof pedido, NULL);
            envio = agora;
        }
        tox_iterate(t, NULL);
        usleep(tox_iteration_interval(t) * 1000);
    }
    for (int i = 0; i < 40; i++) { tox_iterate(t, NULL); usleep(50000); }
    tox_kill(t);
    return 0;
}
'''

SCRIPT = r'''#!/bin/sh
# RRFS - espera a liberação pelo cliente OU a senha digitada no local
C=/etc/rrfs-luks
senha() { exec /lib/cryptsetup/askpass "Senha LUKS (ou libere pelo cliente RRFS): "; }
T=/run/rrfs-remoto; mkdir -p "$T"; chmod 700 "$T"
for m in $(cat $C/modulos); do modprobe "$m" 2>/dev/null; done
sleep 3
PIDS=""
for i in /sys/class/net/*; do
    n=${i##*/}; [ "$n" = lo ] && continue
    ip link set "$n" up 2>/dev/null
    if [ -d "$i/wireless" ]; then
        [ -s $C/wpa.conf ] || continue
        wpa_supplicant -B -P "$T/wpa.$n" -i "$n" -c $C/wpa.conf >/dev/null 2>&1
    fi
    ( while ! ipconfig -t 20 "$n" >/dev/null 2>&1; do sleep 5; done ) &
    PIDS="$PIDS $!"
done
ip link set lo up 2>/dev/null
$C/rrfs-boot $C/boot.conf >"$T/k" 2>/dev/console &
B=$!
senha </dev/console >"$T/s" &
A=$!
while kill -0 $A 2>/dev/null; do
    [ -s "$T/k" ] && ! kill -0 $B 2>/dev/null && break
    sleep 1
done
if [ -s "$T/k" ] && ! kill -0 $B 2>/dev/null; then
    kill $A 2>/dev/null; R="$T/k"; sleep 2
else
    wait $A; R="$T/s"
fi
kill $B $PIDS 2>/dev/null
for p in "$T"/wpa.*; do [ -f "$p" ] && kill "$(cat "$p")" 2>/dev/null; done
for i in /sys/class/net/*; do
    n=${i##*/}; [ "$n" = lo ] && continue
    ip addr flush dev "$n" 2>/dev/null; ip link set "$n" down 2>/dev/null
done
cat "$R"
rm -rf "$T"
'''

HOOK_TXT = r'''#!/bin/sh
PREREQ=""
case "$1" in prereqs) echo "$PREREQ"; exit 0 ;; esac
. /usr/share/initramfs-tools/hook-functions
C=/etc/rrfs-luks
[ -x $C/rrfs-boot ] || exit 0
mkdir -p "$DESTDIR$C"
cp -p $C/remoto.sh $C/boot.conf $C/wpa.conf $C/modulos "$DESTDIR$C/"
copy_exec $C/rrfs-boot $C
for m in $(cat $C/modulos); do manual_add_modules "$m"; done
if [ -s $C/wpa.conf ]; then
    copy_exec /sbin/wpa_supplicant /sbin
    mkdir -p "$DESTDIR/lib/firmware"
    cp -L /lib/firmware/regulatory.db* "$DESTDIR/lib/firmware/" 2>/dev/null
fi
exit 0
'''


def _pub(sk):
    return X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes(
        ser.Encoding.Raw, ser.PublicFormat.Raw)


def _nm(args):
    rc, out, _ = dl._run(['nmcli'] + args)
    return out.rstrip('\n') if rc == 0 else ''


def _wifi(base_dir):
    """Todas as redes Wi-Fi salvas -> (conf, usadas, fora)."""
    redes, fora = {}, []          # ssid -> (prioridade, senha)
    for ln in _nm(['-t', '-f', 'TYPE,UUID', 'connection',
                   'show']).splitlines():
        tipo, _, uuid = ln.partition(':')
        if tipo != '802-11-wireless':
            continue

        def campo(c):
            return re.sub(r'\\(.)', r'\1', _nm(
                ['-s', '-g', c, 'connection', 'show', uuid]))
        ssid = campo('802-11-wireless.ssid')
        if not ssid or campo('802-11-wireless.mode') == 'ap':
            continue
        km = campo('802-11-wireless-security.key-mgmt')
        psk = campo('802-11-wireless-security.psk')
        if (km and km != 'wpa-psk') or (km and not psk):
            fora.append(ssid)
            continue
        try:
            pri = int(campo('connection.autoconnect-priority') or 0)
        except ValueError:
            pri = 0
        redes[ssid] = (pri, psk if km else '')
    try:                  # redes do RRFS ainda sem perfil (sem placa)
        with open(os.path.join(base_dir, 'dados', 'rede.json')) as f:
            for ssid, d in json.load(f).get('segredos', {}).items():
                redes.setdefault(ssid, (0, d.get('senha', '')))
    except (OSError, ValueError):
        pass
    blocos = []
    ordem = sorted(redes.items(), key=lambda x: (x[1][0], x[0]))
    for i, (ssid, (_, psk)) in enumerate(ordem):
        b = ssid.encode()
        if psk and len(psk) != 64:
            psk = hashlib.pbkdf2_hmac('sha1', psk.encode(), b, 4096, 32).hex()
        seg = f'psk={psk}\n key_mgmt=WPA-PSK' if psk else 'key_mgmt=NONE'
        blocos.append(f'network={{\n ssid={b.hex()}\n scan_ssid=1\n '
                      f'priority={i}\n {seg}\n}}\n')
    return ''.join(blocos), sorted(redes), fora


def _modulos(wifi):
    mods = []
    for n in os.listdir('/sys/class/net'):
        m = f'/sys/class/net/{n}/device/driver/module'
        if os.path.exists(m):
            nome = os.path.basename(os.path.realpath(m))
            mods.append(nome)
            try:                       # ex.: iwlmvm sobre iwlwifi
                mods += os.listdir(f'/sys/module/{nome}/holders')
            except OSError:
                pass
    if not mods:
        raise RuntimeError('Nenhuma placa de rede física encontrada.')
    if wifi:
        mods += ['cfg80211', 'mac80211', 'ccm', 'gcm', 'ctr', 'cmac']
    return ' '.join(dict.fromkeys(mods))


def _nos(lista):
    linhas = []
    # os com relay TCP primeiro (funcionam mesmo com UDP bloqueado)
    for n in sorted(lista, key=lambda x: not x.get('tcp_ports'))[:64]:
        try:                  # no boot não há DNS: grava o IP já resolvido
            ip = socket.getaddrinfo(n['ip'], None, socket.AF_INET)[0][4][0]
            pk = bytes.fromhex(n['chave_publica']).hex()
            tcp = (n.get('tcp_ports') or [n['porta']])[0]
            linhas.append(f"no {ip} {int(n['porta'])} {int(tcp)} {pk}")
        except (OSError, KeyError, ValueError):
            continue
    if not linhas:
        raise RuntimeError('Nenhum nó de bootstrap do Tox disponível.')
    return linhas[:64]


def compilar(destino):
    faltam = not shutil.which('gcc') or not all(os.path.exists(p) for p in (
        '/usr/include/sodium.h', '/usr/include/tox/tox.h'))
    env = dict(os.environ, DEBIAN_FRONTEND='noninteractive')
    pacotes = (['gcc', 'libc6-dev', 'libtoxcore-dev', 'libsodium-dev']
               if faltam else [])
    if not os.path.exists('/sbin/wpa_supplicant'):
        pacotes.append('wpasupplicant')
    if pacotes:
        rc, _, err = dl._run(['apt-get', 'install', '-y', '-qq'] + pacotes,
                             env=env, timeout=900)
        if rc:
            raise RuntimeError('apt: ' + err[-200:])
    dl._escrever(destino + '.c', FONTE_C)
    rc, _, err = dl._run(['gcc', '-O2', '-s', '-o', destino, destino + '.c',
                          '-ltoxcore', '-lsodium'], timeout=300)
    os.remove(destino + '.c')
    if rc:
        raise RuntimeError('compilação: ' + err[-300:])
    os.chmod(destino, 0o700)


def _remover(disco):
    for p in [os.path.join(D, a) for a in ARQS]:
        dl._apagar_seguro(p)
    for p in (HOOK, UMASK):
        if os.path.exists(p):
            os.remove(p)
    disco._update_initramfs()


def _desligar(disco):
    texto = dl._ler(dl.CRYPTTAB)
    novo = dl.crypttab(texto, None, None)
    if novo != texto:
        dl._escrever(dl.CRYPTTAB, novo, 0o644)
    _remover(disco)
    disco.cfg.update(remoto=False, redes_boot=[], redes_fora=[])
    disco._salvar()


def sincronizar(disco):
    """Rede salva/removida ou placa nova: atualiza o boot sozinho."""
    if not disco.cfg.get('remoto'):
        return
    with disco._lock:
        vigiar_boot(disco)
        wpa, usadas, fora = _wifi(disco.base_dir)
        mods = _modulos(wpa)
        pw, pm = os.path.join(D, 'wpa.conf'), os.path.join(D, 'modulos')
        if dl._ler(pw) == wpa and dl._ler(pm) == mods:
            return
        antes = dl._ler(pw), dl._ler(pm)
        dl._escrever(pw, wpa)
        dl._escrever(pm, mods)
        ok, err = disco._update_initramfs()
        if not ok:                 # volta, para tentar de novo depois
            dl._escrever(pw, antes[0])
            dl._escrever(pm, antes[1])
            raise RuntimeError(err[-200:])
        disco.cfg.update(redes_boot=usadas, redes_fora=fora)
        disco._salvar()
        disco._evento('Redes do boot atualizadas')


def ativar(disco, nos, a):
    senha = str(a.get('senha', ''))
    try:
        cli_tox = bytes.fromhex(a['tox_pk']).hex()
        cli_l2 = bytes.fromhex(a['l2_pk']).hex()
        assert len(cli_tox) == len(cli_l2) == 64
    except Exception:
        return {'sucesso': False, 'erro': 'Chaves do cliente inválidas.'}
    det, erro = disco._pre(senha)
    if erro:
        return erro
    dev = det['dispositivo']
    with disco._lock:
        try:
            # o antigo TEM de sair: senão o servidor roubado abriria sozinho
            disco.remover_antigo()
            for n in dl.ANTIGO_SLOTS:
                if n in disco._slots_ativos(dev)[0]:
                    ok, err = disco._kill_slot(dev, senha, n)
                    if not ok:
                        raise RuntimeError('não removi o slot antigo: ' + err)
            os.makedirs(D, mode=0o700, exist_ok=True)
            wpa, usadas, fora = _wifi(disco.base_dir)
            tox_sk, l2_sk = os.urandom(32), os.urandom(32)
            conf = [f'tox_sk {tox_sk.hex()}', f'l2_sk {l2_sk.hex()}',
                    f'cli_tox {cli_tox}', f'cli_l2 {cli_l2}'] + _nos(nos)
            compilar(os.path.join(D, 'rrfs-boot'))
            dl._escrever(os.path.join(D, 'boot.conf'), '\n'.join(conf) + '\n')
            dl._escrever(os.path.join(D, 'wpa.conf'), wpa)
            dl._escrever(os.path.join(D, 'modulos'), _modulos(wpa))
            dl._escrever(os.path.join(D, 'remoto.sh'), SCRIPT, 0o700)
            dl._escrever(HOOK, HOOK_TXT, 0o755)
            dl._escrever(UMASK, 'UMASK=0077\n', 0o644)
            dl._escrever(dl.CRYPTTAB, dl.crypttab(
                dl._ler(dl.CRYPTTAB), det['nome'],
                os.path.join(D, 'remoto.sh')), 0o644)
            rc, ident, _ = dl._run([os.path.join(D, 'rrfs-boot'), '--id'])
            ident = ident.strip()
            if rc or len(ident) != 128:
                raise RuntimeError('não li a identidade do hardware')
            chave = ''
            if a.get('auto'):      # chave própria: trocar a senha não afeta
                chave = os.urandom(32).hex()
                ok, err = disco._add_slot(dev, senha, chave, SLOT)
                if not ok or not disco._testar_senha(dev, chave, SLOT):
                    raise RuntimeError('LUKS: ' + err)
            ok, err = disco._update_initramfs()
            img = f'/boot/initrd.img-{os.uname().release}'
            _, lista, _ = dl._run(['lsinitramfs', img], timeout=120)
            if not ok or not all(x in lista for x in (
                    'etc/rrfs-luks/rrfs-boot', 'etc/rrfs-luks/remoto.sh',
                    'etc/rrfs-luks/boot.conf')):
                raise RuntimeError('initramfs incompleto ' + err[-200:])
        except Exception as e:
            _desligar(disco)
            if SLOT in disco._slots_ativos(dev)[0]:
                disco._kill_slot(dev, senha, SLOT)
            disco._evento(f'Falha no desbloqueio remoto: {e}')
            return {'sucesso': False, 'erro': str(e)}
        disco.cfg.update(remoto=True, redes_boot=usadas, redes_fora=fora)
        disco.cfg.pop('boot_alterado', None)
        dl._apagar_seguro(os.path.join(D, 'boot.foto'))
        vigiar_boot(disco)
        disco._salvar()
        disco._evento('Desbloqueio remoto ATIVADO')
        msg = 'Desbloqueio remoto ativado. Redes Wi-Fi no boot: '
        msg += ', '.join(usadas) or 'nenhuma (só cabo)'
        if fora:
            msg += '. NÃO entraram: ' + ', '.join(fora)
        return {'sucesso': True, 'tox_pk': _pub(tox_sk).hex(),
                'l2_pk': _pub(l2_sk).hex(), 'mensagem': msg,
                'hw': ident[:64], 'rede': ident[64:], 'chave': chave}


def foto_boot(pasta='/boot'):
    """Hash de cada arquivo do /boot (e da partição EFI)."""
    foto = {}
    for raiz, _, nomes in os.walk(pasta):
        for n in nomes:
            if n == 'grubenv':       # o GRUB o altera em todo boot
                continue
            p = os.path.join(raiz, n)
            try:
                h = hashlib.sha256()
                with open(p, 'rb') as f:
                    for b in iter(lambda: f.read(1 << 20), b''):
                        h.update(b)
                foto[p] = h.hexdigest()
            except OSError:
                foto[p] = 'ilegivel'
    return foto


def vigiar_boot(disco, pasta='/boot'):
    """Mudança no /boot entre o desligamento e a partida = adulteração.
    A foto fica no disco criptografado. Retorna a lista alterada."""
    arq = os.path.join(D, 'boot.foto')
    with open('/proc/sys/kernel/random/boot_id') as f:
        partida = f.read().strip()
    try:
        antes = json.loads(dl._ler(arq))
    except ValueError:
        antes = {}
    atual = foto_boot(pasta)
    if antes and antes['partida'] != partida:
        a = antes['foto']
        mudou = sorted(k for k in set(a) | set(atual) if a.get(k) != atual.get(k))
        if mudou:
            disco.cfg['boot_alterado'] = mudou[:10]
            disco._salvar()
            disco._evento('ALERTA: /boot alterado com o servidor desligado: '
                          + ', '.join(mudou[:5]))
    dl._escrever(arq, json.dumps({'partida': partida, 'foto': atual}))
    return disco.cfg.get('boot_alterado', [])


def renovar(disco, a):
    """Gera nova identidade de boot (chamado pelo cliente após cada uso)."""
    visto = str(a.get('srv_tox', ''))
    with disco._lock:
        if disco.cfg.get('remoto') and vigiar_boot(disco):
            # só quem conhece a identidade deste servidor recebe o aviso
            conf = dl._ler(os.path.join(D, 'boot.conf'))
            sk = dict(x.split()[:2] for x in conf.splitlines()
                      if x.startswith('tox_sk '))
            if sk and visto in (_pub(bytes.fromhex(sk['tox_sk'])).hex(),
                                disco.cfg.get('renovacao', {}).get('anterior')):
                return {'sucesso': False, 'violado': True,
                        'erro': '/boot foi alterado.'}
        conf = os.path.join(D, 'boot.conf')
        antigo = dl._ler(conf)
        sks = dict(ln.split()[:2] for ln in antigo.splitlines()
                   if ln.startswith(('tox_sk ', 'l2_sk ')))
        if not disco.cfg.get('remoto') or len(sks) != 2:
            return {'sucesso': False, 'erro': 'Desbloqueio remoto inativo.'}
        atual = _pub(bytes.fromhex(sks['tox_sk'])).hex()
        ult = disco.cfg.get('renovacao', {})
        if visto != atual:
            if visto == ult.get('anterior'):    # resposta se perdeu
                return {'sucesso': True, 'tox_pk': atual,
                        'l2_pk': _pub(bytes.fromhex(sks['l2_sk'])).hex()}
            return {'sucesso': False, 'erro': 'Identidade de outro servidor.'}
        tox_sk, l2_sk = os.urandom(32), os.urandom(32)
        linhas = [f'tox_sk {tox_sk.hex()}' if ln.startswith('tox_sk ') else
                  f'l2_sk {l2_sk.hex()}' if ln.startswith('l2_sk ') else ln
                  for ln in antigo.splitlines()]
        dl._escrever(conf, '\n'.join(linhas) + '\n')
        ok, err = disco._update_initramfs()
        if not ok:
            dl._escrever(conf, antigo)
            disco._update_initramfs()
            return {'sucesso': False, 'erro': 'initramfs: ' + err[-150:]}
        disco.cfg['renovacao'] = {'anterior': atual}
        disco._salvar()
        disco._evento('Identidade de boot renovada')
        vigiar_boot(disco)
        return {'sucesso': True, 'tox_pk': _pub(tox_sk).hex(),
                'l2_pk': _pub(l2_sk).hex()}


def desativar(disco, a):
    det, erro = disco._pre(str(a.get('senha', '')))
    if erro:
        return erro
    with disco._lock:
        _desligar(disco)
        dev = det['dispositivo']
        if SLOT in disco._slots_ativos(dev)[0]:
            ok, err = disco._kill_slot(dev, str(a.get('senha', '')), SLOT)
            if not ok:
                return {'sucesso': False, 'erro': 'LUKS: ' + err}
        disco._evento('Desbloqueio remoto DESATIVADO')
    return {'sucesso': True, 'mensagem': 'Desbloqueio remoto desativado.'}
