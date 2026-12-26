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
from modulos import tpm_medido as tm
from modulos import boot_hash as bh

D = dl.CFG_DIR
HOOK = '/etc/initramfs-tools/hooks/rrfs-remoto'
UMASK = '/etc/initramfs-tools/conf.d/rrfs-umask'
SLOT = 5
SLOTS = (5, 6)        # a chave automática alterna entre os dois a cada boot
SLOTS_GUARDA = range(8, 24)     # chaves dos guardiões (guardiao.py)
ARQS = ('remoto.sh', 'rrfs-boot', 'boot.conf', 'wpa.conf', 'modulos',
        'atestar.sh', 'ak.pub', 'ak.priv', 'tpm.json',
        'particoes', 'boot.chave', 'guardioes.json')

FONTE_C = r'''
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>
#include <ftw.h>
#include <sys/stat.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sodium.h>
#include <tox/tox.h>

static unsigned char l2[32], eph_sk[32], eph_pk[32], pedido[129];
static int pronto = 0;
/* quem pode liberar: o cliente (0) e até 8 servidores guardiões */
#define MAXQ 9
static struct { unsigned char tox[32], l2[32]; uint32_t num; size_t prox; time_t completo; } q[MAXQ];
static int nq = 1;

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
    int i = 0;
    while (i < nq && q[i].num != f) i++;
    if (i == nq) return;
    chave_dh(k, eph_sk, q[i].l2);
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
static size_t ler_bin(const char *dir, const char *nome_arq, unsigned char *b, size_t max) {
    char p[300];
    snprintf(p, sizeof p, "%s/%s", dir, nome_arq);
    FILE *f = fopen(p, "rb");
    if (!f) return 0;
    size_t n = fread(b, 1, max, f);
    fclose(f);
    return n;
}
/* [163][efêmera][tam][quote][tam][assinatura][6 PCRs]. O TPM assina os PCRs
   junto com a efêmera: a prova só vale para ESTE boot. */
static size_t atestar(const char *conf, unsigned char *out) {
    char dir[256], cmd[700], eph[65];
    unsigned char q[512], s[200], pcr[192];
    snprintf(dir, sizeof dir, "%s", conf);
    char *barra = strrchr(dir, '/');
    if (!barra) return 0;
    *barra = 0;
    const char *tmp = getenv("RRFS_ATT");
    if (!tmp) tmp = "/run/rrfs-remoto";
    sodium_bin2hex(eph, sizeof eph, eph_pk, 32);
    /* a saída padrão deste programa é a SENHA: o script não pode usá-la */
    snprintf(cmd, sizeof cmd, "sh %s/atestar.sh %s %s %s >/dev/null 2>&1", dir, dir, tmp, eph);
    if (system(cmd)) return 0;
    size_t nq = ler_bin(tmp, "q.msg", q, sizeof q), ns = ler_bin(tmp, "q.sig", s, sizeof s);
    /* 6 PCRs: 192 bytes em SHA-256 ou 120 em SHA-1 */
    size_t np = ler_bin(tmp, "q.pcr", pcr, sizeof pcr);
    if (!nq || !ns || (np != 192 && np != 120)) return 0;
    unsigned char *o = out;
    *o++ = 163;
    memcpy(o, eph_pk, 32); o += 32;
    *o++ = nq >> 8; *o++ = nq & 255; memcpy(o, q, nq); o += nq;
    *o++ = ns >> 8; *o++ = ns & 255; memcpy(o, s, ns); o += ns;
    memcpy(o, pcr, np); o += np;
    return o - out;
}
/* resumo do /boot: o mesmo cálculo de modulos/boot_hash.py */
static char *arqs[4096];
static int n_arqs = 0, erro_arqs = 0;
static size_t base_len;
static int juntar_arq(const char *p, const struct stat *st, int tipo, struct FTW *f) {
    if (tipo == FTW_NS || tipo == FTW_DNR) erro_arqs = 1;
    if (tipo != FTW_F || !S_ISREG(st->st_mode)) return 0;
    (void)f;
    if (!strcmp(p + base_len + 1, "grub/grubenv") || !strcmp(p + base_len + 1, "rrfs.selo") ||
        !strcmp(p + base_len + 1, "rrfs.politica"))
        return 0;
    if (n_arqs >= 4096) { erro_arqs = 1; return 0; }
    arqs[n_arqs++] = strdup(p + base_len + 1);
    return 0;
}
static int ordem(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}
static int resumo_boot(const char *dir, unsigned char *out) {
    static unsigned char buf[65536];
    crypto_hash_sha256_state total, h;
    unsigned char d[32];
    char p[4200];
    base_len = strlen(dir);
    if (nftw(dir, juntar_arq, 16, FTW_PHYS) || erro_arqs || !n_arqs) return 0;
    qsort(arqs, n_arqs, sizeof *arqs, ordem);
    crypto_hash_sha256_init(&total);
    for (int i = 0; i < n_arqs; i++) {
        snprintf(p, sizeof p, "%s/%s", dir, arqs[i]);
        FILE *f = fopen(p, "rb");
        if (!f) return 0;
        size_t n;
        crypto_hash_sha256_init(&h);
        while ((n = fread(buf, 1, sizeof buf, f)) > 0) crypto_hash_sha256_update(&h, buf, n);
        int ruim = ferror(f);
        fclose(f);
        if (ruim) return 0;
        crypto_hash_sha256_final(&h, d);
        crypto_hash_sha256_update(&total, (unsigned char *)arqs[i], strlen(arqs[i]) + 1);
        crypto_hash_sha256_update(&total, d, 32);
    }
    crypto_hash_sha256_final(&total, out);
    return 1;
}
/* [u32 tam][política assinada][registro do TPM], enviado em pedaços */
#define PEDACO 1200
static unsigned char *bloco = NULL;
static size_t n_bloco = 0;
static void juntar_arquivo(const char *nome_arq, size_t max) {
    FILE *f = fopen(nome_arq, "rb");
    if (!f) return;
    bloco = realloc(bloco, n_bloco + max);
    if (bloco) n_bloco += fread(bloco + n_bloco, 1, max, f);
    else n_bloco = 0;
    fclose(f);
}
static void montar_bloco(const char *pasta_boot) {
    const char *log = getenv("RRFS_LOG");
    char p[4200];
    bloco = calloc(1, 4);
    if (!bloco) return;
    n_bloco = 4;
    if (pasta_boot) {
        snprintf(p, sizeof p, "%s/rrfs.politica", pasta_boot);
        juntar_arquivo(p, 120000);
    }
    size_t np = n_bloco - 4;
    bloco[0] = np >> 24; bloco[1] = np >> 16; bloco[2] = np >> 8; bloco[3] = np;
    juntar_arquivo(log ? log : "/sys/kernel/security/tpm0/binary_bios_measurements", 200000);
}
int main(int argc, char **argv) {
    char linha[512], a[128], b[128], c[128], e[128];
    unsigned char tox_sk[32], k[32];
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
        else if (n == 2 && !strcmp(a, "cli_tox")) { hex(b, q[0].tox); vistos |= 4; }
        else if (n == 2 && !strcmp(a, "cli_l2")) { hex(b, q[0].l2); vistos |= 8; }
        else if (n == 3 && !strcmp(a, "guard") && nq < MAXQ) {
            hex(b, q[nq].tox); hex(c, q[nq].l2); nq++;
        }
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
    /* [164][efêmera][resumo do /boot][selo][autenticação] */
    unsigned char rboot[137] = {0};
    int n_rboot = 0;
    const char *pasta_boot = getenv("RRFS_BOOT");
    rboot[0] = 164;
    memcpy(rboot + 1, eph_pk, 32);
    if (pasta_boot && resumo_boot(pasta_boot, rboot + 33)) {
        char caminho[4200];
        snprintf(caminho, sizeof caminho, "%s/rrfs.selo", pasta_boot);
        FILE *fs = fopen(caminho, "rb");
        if (fs) {
            if (fread(rboot + 65, 1, 40, fs) != 40) memset(rboot + 65, 0, 40);
            fclose(fs);
        }
        n_rboot = sizeof rboot;
    }
    unsigned char prova[1100];
    size_t n_prova = atestar(argv[1], prova);
    if (n_prova) montar_bloco(pasta_boot);
    size_t total = (n_bloco + PEDACO - 1) / PEDACO;

    struct Tox_Options *o = tox_options_new(NULL);
    tox_options_set_ipv6_enabled(o, false);   /* só IPv4 */
    tox_options_set_savedata_type(o, TOX_SAVEDATA_TYPE_SECRET_KEY);
    tox_options_set_savedata_data(o, tox_sk, 32);
    fprintf(stderr, "RRFS: %d nos Tox; aguardando a rede...\n", nn);
    while (!tem_rede()) sleep(1);
    Tox *t = NULL;
    time_t boot = 0, envio = 0, aviso = 0, online = 0;
    while (!pronto) {
        time_t agora = time(NULL);
        /* 90 s sem rede Tox: recria o nó */
        if (t && agora - online > 90) { tox_kill(t); t = NULL; }
        if (!t) {
            t = tox_new(o, NULL);
            if (!t) { fprintf(stderr, "RRFS: falha ao iniciar o Tox\n"); sleep(5); continue; }
            tox_callback_friend_lossless_packet(t, recebido);
            for (int i = 0; i < nq; i++) {
                q[i].num = tox_friend_add_norequest(t, q[i].tox, NULL);
                q[i].prox = 0;
            }
            online = agora; boot = 0;
        }
        int rede = tox_self_get_connection_status(t);
        if (rede) online = agora;
        if (agora - aviso >= 15) {
            int g = 0;
            for (int i = 1; i < nq; i++)
                if (tox_friend_get_connection_status(t, q[i].num, NULL)) g++;
            fprintf(stderr, "\nRRFS: rede Tox: %s | cliente: %s", nome(rede),
                    tox_friend_get_connection_status(t, q[0].num, NULL) ? "CONECTADO" : "procurando");
            if (nq > 1) fprintf(stderr, " | guardioes: %d de %d", g, nq - 1);
            fputc('\n', stderr);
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
            for (int i = 0; i < nq; i++) {
                chave_dh(k, l2, q[i].l2);
                crypto_generichash(pedido + 97, 32, pedido + 1, 96, k, 32);
                if (n_rboot) {
                    crypto_generichash(rboot + 105, 32, rboot + 1, 104, k, 32);
                    tox_friend_send_lossless_packet(t, q[i].num, rboot, n_rboot, NULL);
                }
                if (n_prova) tox_friend_send_lossless_packet(t, q[i].num, prova, n_prova, NULL);
                tox_friend_send_lossless_packet(t, q[i].num, pedido, sizeof pedido, NULL);
            }
            envio = agora;
        }
        /* registro do boot: manda o que couber na fila; repete após 30 s */
        for (int i = 0; i < nq; i++) {
            if (!tox_friend_get_connection_status(t, q[i].num, NULL)) q[i].prox = 0;
            else if (q[i].prox >= total && total && agora - q[i].completo > 30) q[i].prox = 0;
            while (q[i].prox < total) {
                unsigned char pc[37 + PEDACO];
                size_t p = q[i].prox, n = n_bloco - p * PEDACO;
                if (n > PEDACO) n = PEDACO;
                pc[0] = 165; memcpy(pc + 1, eph_pk, 32);
                pc[33] = p >> 8; pc[34] = p; pc[35] = total >> 8; pc[36] = total;
                memcpy(pc + 37, bloco + p * PEDACO, n);
                if (!tox_friend_send_lossless_packet(t, q[i].num, pc, 37 + n, NULL)) break;
                if (++q[i].prox == total) q[i].completo = agora;
            }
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
# linha do kernel alterada no menu de boot (shell, modo de recuperação...):
# não libera à distância, só com a senha digitada no local
if grep -qE '(^| )(init=|rdinit=|systemd\.(unit|run|debug_shell))|(^| )(break|single|emergency|rescue|1|s|S)(=| |$)' /proc/cmdline; then
    echo "RRFS: parametros de boot alterados; desbloqueio remoto desligado" >/dev/console
    rm -rf "$T"
    senha </dev/console
fi
# sem panic=, errar a senha abriria um terminal com o TPM ainda válido
if ! grep -qE '(^| )panic=-?[1-9]' /proc/cmdline; then
    echo "RRFS: falta panic= na linha do kernel; desbloqueio remoto desligado" >/dev/console
    rm -rf "$T"
    senha </dev/console
fi
for m in $(cat $C/modulos) tpm_crb tpm_tis; do modprobe "$m" 2>/dev/null; done
[ -s $C/ak.priv ] && mount -t securityfs securityfs /sys/kernel/security 2>/dev/null
sleep 3
# monta o /boot somente leitura para o programa calcular o resumo
BM=/run/rrfs-bootfs
if [ -s $C/particoes ]; then
    mkdir -p $BM
    ok=1
    while read -r uuid fs sub; do
        n=0; while [ ! -e /dev/disk/by-uuid/$uuid ] && [ $n -lt 15 ]; do sleep 1; n=$((n+1)); done
        op=ro; case $fs in ext3|ext4) op=ro,noload ;; esac
        mount -t $fs -o $op /dev/disk/by-uuid/$uuid $BM/$sub 2>/dev/console || ok=0
    done < $C/particoes
    [ $ok = 1 ] && export RRFS_BOOT=$BM
fi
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
wait $B 2>/dev/null
umount $BM/efi 2>/dev/null; umount $BM 2>/dev/null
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
if [ -s $C/particoes ]; then
    cp -p $C/particoes "$DESTDIR$C/"
    for m in ext4 vfat nls_cp437 nls_ascii nls_iso8859_1; do manual_add_modules $m; done
fi
copy_exec $C/rrfs-boot $C
for m in $(cat $C/modulos); do manual_add_modules "$m"; done
if [ -s $C/wpa.conf ]; then
    copy_exec /sbin/wpa_supplicant /sbin
    mkdir -p "$DESTDIR/lib/firmware"
    cp -L /lib/firmware/regulatory.db* "$DESTDIR/lib/firmware/" 2>/dev/null
fi
if [ -s $C/ak.priv ]; then
    cp -p $C/atestar.sh $C/ak.pub $C/ak.priv "$DESTDIR$C/"
    copy_exec /usr/bin/tpm2
    for l in /usr/lib/*/libtss2-tcti-device.so*; do copy_exec "$l"; done
    manual_add_modules tpm_crb
    manual_add_modules tpm_tis
fi
exit 0
'''

ATESTAR = r'''#!/bin/sh
# uso: atestar.sh pasta_conf pasta_tmp efemera_hex
set -e
export TPM2TOOLS_TCTI="${TPM2TOOLS_TCTI:-device:/dev/tpmrm0}"
C=$1; T=$2
limpar() { case "$TPM2TOOLS_TCTI" in *tpmrm*) ;; *) tpm2 flushcontext -t ;; esac; }
mkdir -p "$T"
n=0; while [ "$TPM2TOOLS_TCTI" = device:/dev/tpmrm0 ] && [ ! -e /dev/tpmrm0 ] && [ $n -lt 15 ]; do sleep 1; n=$((n+1)); done
limpar
tpm2 createprimary -C o -G ecc -g sha256 -a 'fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|decrypt|noda' -c "$T/p.ctx"; limpar
tpm2 load -C "$T/p.ctx" -u "$C/ak.pub" -r "$C/ak.priv" -c "$T/ak.ctx"; limpar
tpm2 quote -c "$T/ak.ctx" -l sha256:0,2,4,7,8,9 -q "$3" -g sha256 -f plain -m "$T/q.msg" -s "$T/q.sig"; limpar
tpm2 pcrread sha256:0,2,4,7,8,9 -o "$T/q.pcr"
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
    bh.remover()
    disco._update_initramfs()


def _desligar(disco):
    texto = dl._ler(dl.CRYPTTAB)
    novo = dl.crypttab(texto, None, None)
    if novo != texto:
        dl._escrever(dl.CRYPTTAB, novo, 0o644)
    _remover(disco)
    disco.cfg.update(remoto=False, redes_boot=[], redes_fora=[])
    disco._salvar()


PANIC = '/etc/default/grub.d/rrfs-boot.cfg'


def _exigir_panic(cmdline='/proc/cmdline'):
    """O kernel precisa de panic=: assim uma falha REINICIA em vez de abrir
    um terminal no initramfs."""
    with open(cmdline) as f:
        if re.search(r'(^| )panic=-?[1-9]', f.read()):
            return ''
    try:
        os.makedirs(os.path.dirname(PANIC), exist_ok=True)
        with open(PANIC, 'w') as f:
            f.write('GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX panic=30"\n')
    except OSError as e:
        return f'não gravei {PANIC}: {e}'
    with bh.autorizada():
        rc, _, err = dl._run(['update-grub'], timeout=300)
    if rc:
        return 'update-grub falhou: ' + err[-200:]
    return ('Preparei o GRUB (panic=30). REINICIE o servidor e clique em '
            'Ativar de novo.')


def _particoes():
    """/boot e ESP separados -> linhas 'uuid tipo subpasta' para o boot."""
    linhas = []
    for ponto, sub in (('/boot', '.'), ('/boot/efi', 'efi')):
        rc, out, _ = dl._run(['findmnt', '-no', 'UUID,FSTYPE', '--mountpoint',
                              ponto])
        p = out.split()
        if not rc and len(p) == 2:
            linhas.append(f'{p[0]} {p[1]} {sub}')
        elif sub == '.':
            return ''           # /boot dentro do disco criptografado
    return '\n'.join(linhas) + '\n'


def sincronizar(disco):
    """Rede salva/removida ou placa nova: atualiza o boot sozinho."""
    if not disco.cfg.get('remoto'):
        return
    with disco._lock:
        vigiar_boot(disco)
        if bh.status() == 'alterado' and not disco.cfg.get('avisou_boot'):
            disco.cfg['avisou_boot'] = True
            disco._salvar()
            disco._evento('ALERTA: /boot alterado sem autorização (não foi o '
                          'apt nem o RRFS): '
                          + ', '.join(bh.mudancas()[:5]))
        wpa, usadas, fora = _wifi(disco.base_dir)
        mods = _modulos(wpa)
        pw, pm = os.path.join(D, 'wpa.conf'), os.path.join(D, 'modulos')
        if dl._ler(pw) == wpa and dl._ler(pm) == mods:
            return
        antes = dl._ler(pw), dl._ler(pm)
        with bh.autorizada():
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
    erro = _exigir_panic()
    if erro:
        return {'sucesso': False, 'erro': erro}
    with disco._lock:
        try:
            # o antigo TEM de sair: senão o servidor roubado abriria sozinho
            disco.remover_antigo()
            for n in dl.ANTIGO_SLOTS:
                if n in disco._slots_ativos(dev)[0]:
                    ok, err = disco._kill_slot(dev, senha, n)
                    if not ok:
                        raise RuntimeError('não removi o slot antigo: ' + err)
            for n in SLOTS_GUARDA:      # guardiões antigos deixam de valer
                if n in disco._slots_ativos(dev)[0]:
                    ok, err = disco._kill_slot(dev, senha, n)
                    if not ok:
                        raise RuntimeError('não removi guardião antigo: ' + err)
            dl._apagar_seguro(os.path.join(D, 'guardioes.json'))
            os.makedirs(D, mode=0o700, exist_ok=True)
            ak, base = '', None
            if tm.disponivel():
                if not shutil.which('tpm2'):
                    rc, _, err = dl._run(
                        ['apt-get', 'install', '-y', '-qq', 'tpm2-tools'],
                        env=dict(os.environ, DEBIAN_FRONTEND='noninteractive'),
                        timeout=900)
                    if rc:
                        raise RuntimeError('apt: ' + err[-200:])
                # antes de regerar o initramfs!
                base = tm.calibrar()
            wpa, usadas, fora = _wifi(disco.base_dir)
            tox_sk, l2_sk = os.urandom(32), os.urandom(32)
            conf = [f'tox_sk {tox_sk.hex()}', f'l2_sk {l2_sk.hex()}',
                    f'cli_tox {cli_tox}', f'cli_l2 {cli_l2}'] + _nos(nos)
            compilar(os.path.join(D, 'rrfs-boot'))
            if base:
                ak = tm.criar_chave(D)
                tm.salvar(base, os.path.join(D, 'tpm.json'))
                dl._escrever(os.path.join(D, 'atestar.sh'),
                             ATESTAR.replace('sha256:0,2,4,7,8,9',
                                             tm.lista(base['alg'])), 0o700)
            dl._escrever(os.path.join(D, 'boot.conf'), '\n'.join(conf) + '\n')
            dl._escrever(os.path.join(D, 'wpa.conf'), wpa)
            dl._escrever(os.path.join(D, 'modulos'), _modulos(wpa))
            dl._escrever(os.path.join(D, 'remoto.sh'), SCRIPT, 0o700)
            dl._escrever(os.path.join(D, 'particoes'), _particoes())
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
        boot_k = ''
        if dl._ler(os.path.join(D, 'particoes')):
            chave_selo = os.urandom(32)
            fd = os.open(bh.CHAVE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'wb') as f:
                f.write(chave_selo)
            boot_k = chave_selo.hex()
            bh.aprovar()         # o estado atual foi aprovado com a senha
            bh.instalar_gancho()
        disco.cfg.update(remoto=True, redes_boot=usadas, redes_fora=fora)
        disco.cfg.pop('avisou_boot', None)
        disco.cfg.pop('boot_alterado', None)
        dl._apagar_seguro(os.path.join(D, 'boot.foto'))
        vigiar_boot(disco)
        disco._salvar()
        disco._evento('Desbloqueio remoto ATIVADO')
        msg = ('Desbloqueio remoto ativado COM boot medido pelo TPM. ' if ak
               else 'Desbloqueio remoto ativado SEM TPM: o cliente confere os '
               'arquivos do /boot (pega vírus e alterações comuns; um atacante '
               'que reescreva o programa de boot pode enganar a conferência). '
               if boot_k else 'Desbloqueio remoto ativado SEM TPM e sem /boot '
               'separado: adulteração do boot NÃO é detectada. ')
        if base and base['alg'] == 'sha1':
            msg += ('Este TPM só mede em SHA-1: a proteção vale, com margem '
                    'menor que em SHA-256. ')
        sem = '' if ak else tm.motivo_sem_uso()
        if sem:
            msg = (f'ATENÇÃO, o TPM não está sendo usado: {sem}. ' + msg +
                   'Recomendado: NÃO usar liberação automática. ')
            disco._evento(f'TPM não usado: {sem}')
        msg += 'Redes Wi-Fi no boot: '
        msg += ', '.join(usadas) or 'nenhuma (só cabo)'
        if fora:
            msg += '. NÃO entraram: ' + ', '.join(fora)
        return {'sucesso': True, 'tox_pk': _pub(tox_sk).hex(),
                'l2_pk': _pub(l2_sk).hex(), 'mensagem': msg,
                'hw': ident[:64], 'rede': ident[64:], 'chave': chave,
                'ak': ak, 'pol': (tm.politica(base) if base else {}),
                'boot': bh.aprovado(), 'boot_n': bh.numero(),
                'boot_k': boot_k}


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
        if mudou and not (bh.aprovado() and bh.confere()):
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
        if not bh.confere():
            return {'sucesso': False,
                    'erro': '/boot alterado sem autorização.'}
        tox_sk, l2_sk = os.urandom(32), os.urandom(32)
        linhas = [f'tox_sk {tox_sk.hex()}' if ln.startswith('tox_sk ') else
                  f'l2_sk {l2_sk.hex()}' if ln.startswith('l2_sk ') else ln
                  for ln in antigo.splitlines()]
        with bh.autorizada():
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
                'l2_pk': _pub(l2_sk).hex(), 'pol': _politica(),
                'boot': bh.aprovado(), 'boot_n': bh.numero()}


def _slot_da_chave(disco, a):
    """-> (dispositivo, chave, slot que ela abre, outro slot, erro)."""
    chave = str(a.get('chave', ''))
    det = disco._detectar()
    if not disco.cfg.get('remoto') or not det.get('luks'):
        return None, '', 0, 0, 'Desbloqueio remoto inativo.'
    dev = det['dispositivo']
    if len(chave) == 64 and all(c in '0123456789abcdef' for c in chave):
        ativos = disco._slots_ativos(dev)[0]
        for n, outro in (SLOTS, SLOTS[::-1]):
            if n in ativos and disco._testar_senha(dev, chave, n):
                return dev, chave, n, outro, ''
    return None, '', 0, 0, 'A chave apresentada não abre o disco.'


def chave_trocar(disco, a):
    """Cria a PRÓXIMA chave automática. A atual continua valendo até o
    cliente avisar que guardou a nova: nunca há momento sem chave."""
    with disco._lock:
        dev, atual, slot, outro, erro = _slot_da_chave(disco, a)
        if erro:
            return {'sucesso': False, 'erro': erro}
        if outro in disco._slots_ativos(dev)[0]:    # sobra de troca anterior
            ok, err = disco._kill_slot(dev, atual, outro)
            if not ok:
                return {'sucesso': False, 'erro': 'LUKS: ' + err}
        nova = os.urandom(32).hex()
        ok, err = disco._add_slot(dev, atual, nova, outro)
        if not ok or not disco._testar_senha(dev, nova, outro):
            return {'sucesso': False, 'erro': 'LUKS: ' + err}
    return {'sucesso': True, 'chave': nova}


def chave_confirmar(disco, a):
    """O cliente guardou a nova chave: apaga a anterior do disco."""
    with disco._lock:
        dev, nova, slot, outro, erro = _slot_da_chave(disco, a)
        if erro:
            return {'sucesso': False, 'erro': erro}
        if outro in disco._slots_ativos(dev)[0]:
            ok, err = disco._kill_slot(dev, nova, outro)
            if not ok:
                return {'sucesso': False, 'erro': 'LUKS: ' + err}
        disco._evento('Chave automática do disco trocada')
    return {'sucesso': True}


def _politica():
    base = tm.carregar(os.path.join(D, 'tpm.json'))
    return tm.politica(base) if base else {}


def medidas(disco, a):
    """PCRs esperados agora (o cliente consulta de tempos em tempos)."""
    with disco._lock:
        if not disco.cfg.get('remoto') or vigiar_boot(disco):
            return {'sucesso': False, 'erro': 'indisponível'}
        st = bh.status()
        if st == 'atualizando':
            return {'sucesso': False, 'erro':
                    'O sistema está atualizando o /boot; tente em alguns '
                    'minutos.'}
        if st != 'ok':
            return {'sucesso': False, 'erro':
                    'O /boot foi alterado sem autorização. Aba Disco: confira '
                    'e aprove, se foi você.'}
        return {'sucesso': True, 'pol': _politica(), 'boot': bh.aprovado(),
                'boot_n': bh.numero()}


def aprovar_boot(disco, a):
    """O administrador mexeu no /boot fora do apt (ex.: senha do GRUB)."""
    det, erro = disco._pre(str(a.get('senha', '')))
    if erro:
        return erro
    with disco._lock:
        if not bh.aprovado():
            return {'sucesso': False, 'erro': 'Verificação do /boot inativa.'}
        bh.aprovar()
        disco.cfg.pop('boot_alterado', None)
        disco.cfg.pop('avisou_boot', None)
        disco._salvar()
        disco._evento('/boot aprovado pelo administrador')
    return {'sucesso': True, 'mensagem': '/boot atual aprovado.'}


def desativar(disco, a):
    det, erro = disco._pre(str(a.get('senha', '')))
    if erro:
        return erro
    with disco._lock:
        _desligar(disco)
        dev = det['dispositivo']
        for n in SLOTS + tuple(SLOTS_GUARDA):
            if n in disco._slots_ativos(dev)[0]:
                ok, err = disco._kill_slot(dev, str(a.get('senha', '')), n)
                if not ok:
                    return {'sucesso': False, 'erro': 'LUKS: ' + err}
        disco._evento('Desbloqueio remoto DESATIVADO')
    return {'sucesso': True, 'mensagem': 'Desbloqueio remoto desativado.'}
