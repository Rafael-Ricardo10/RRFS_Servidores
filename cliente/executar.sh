#!/usr/bin/env bash
# RRFS Servidores - launcher (executa o cliente dentro do distrobox)
APP_DIR="$HOME/.local/share/RRFS-Servidor"
CONTAINER="debian13"
PORTA=2100

porta_em_uso() {
    if command -v ss >/dev/null 2>&1; then
        ss -ltn 2>/dev/null | grep -q ":$PORTA "
    else
        (exec 3<>/dev/tcp/127.0.0.1/$PORTA) 2>/dev/null
    fi
}

if porta_em_uso; then
    # já está rodando: só abre o painel (exceto no autostart)
    # pede ao cliente que abra a JANELA (nunca o navegador)
    [ "${1:-}" = "--autostart" ] || curl -fsS -m 5 -X POST \
        -H "X-RRFS-Token: $(cat "$APP_DIR/dados_tox_cliente/token_admin")" \
        "http://127.0.0.1:$PORTA/api/janela" >/dev/null 2>&1 || \
        notify-send "RRFS" "Não consegui abrir a janela. Encerre pela bandeja e abra de novo." 2>/dev/null
    exit 0
fi

mkdir -p "$APP_DIR/dados_tox_cliente"
cd "$APP_DIR" || exit 1

export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
export DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}"
export PYSTRAY_BACKEND="${PYSTRAY_BACKEND:-appindicator}"

# Inicia o container Debian (se parado) e roda o cliente dentro dele
exec distrobox enter "$CONTAINER" -- env \
    PYSTRAY_BACKEND="${PYSTRAY_BACKEND:-}" \
    "$APP_DIR/env/bin/python3" "$APP_DIR/cliente_tox.py" \
    >> "$APP_DIR/dados_tox_cliente/launcher.log" 2>&1 </dev/null
