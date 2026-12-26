#!/bin/bash
# ╔══════════════════════════════════════════════════════════════╗
# ║      RRFS Servidores v4.2 - Instalador / Gerenciador        ║
# ║      Execute como root:  sudo bash instalar.sh [comando]    ║
# ║      comandos: instalar | atualizar | id | status | logs |  ║
# ║                desinstalar                                  ║
# ╚══════════════════════════════════════════════════════════════╝

VERDE='\033[0;32m'; AMARELO='\033[1;33m'; VERMELHO='\033[0;31m'
AZUL='\033[0;34m'; CIANO='\033[0;36m'; BRANCO='\033[1;37m'; RESET='\033[0m'

INSTALL_DIR="/DATA/AppData/RRFS_Servidores"
VENV_DIR="${INSTALL_DIR}/venv"
DADOS_DIR="${INSTALL_DIR}/dados"
SERVICE_NAME="RRFS_Servidores"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
LOG_FILE="${DADOS_DIR}/logs/erros.log"
ID_FILE="${DADOS_DIR}/tox/rrfs_id.txt"
SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SAIDA_LIBERADA=0

log()    { echo -e "${VERDE}  [✓]${RESET} $1"; }
warn()   { echo -e "${AMARELO}  [!]${RESET} $1"; }
erro()   { echo -e "${VERMELHO}  [✗]${RESET} $1"; }
info()   { echo -e "${AZUL}  [→]${RESET} $1"; }
titulo() { echo -e "\n${CIANO}${BRANCO}$1${RESET}\n"; }

verificar_root() {
    if [ "$(id -u)" -ne 0 ]; then erro "Execute como root: sudo bash instalar.sh"; exit 1; fi
}

sistema_instalado() { [ -f "${INSTALL_DIR}/rrfs_servidor.py" ] && [ -f "${SERVICE_FILE}" ]; }

verificar_origem() {
    if [ "${SOURCE_DIR}" = "${INSTALL_DIR}" ]; then
        erro "Rode o instalador de FORA de ${INSTALL_DIR} (ex.: /root/rrfs-servidor)."
        return 1
    fi
    local f faltando=0
    for f in rrfs_servidor.py requirements.txt modulos/tox_remoto.py modulos/firewall_ufw.py \
             modulos/rpc.py modulos/estado.py modulos/rede_wifi.py modulos/hardware_kernel.py \
             modulos/atualizacoes.py modulos/antivirus.py modulos/selinux.py modulos/config_io.py \
             modulos/utils.py modulos/cripto_l2.py modulos/farol_lan.py modulos/arquivos.py modulos/servicos_sistema.py modulos/disco_luks.py \
             modulos/disco_remoto.py modulos/usuarios.py modulos/tpm_medido.py modulos/boot_hash.py modulos/energia.py modulos/guardiao.py modulos/verificador.py; do
        if [ ! -f "${SOURCE_DIR}/${f}" ]; then erro "Arquivo ausente no pacote: ${f}"; faltando=1; fi
    done
    [ "${faltando}" -eq 0 ]
}

libtox_presente() {
    ldconfig -p 2>/dev/null | grep -q 'libtoxcore\.so'
}

liberar_saida_temporaria() {
    if command -v ufw >/dev/null 2>&1 && \
       ufw status 2>/dev/null | grep -q "Status: active"; then
        info "UFW ativo: liberando tráfego de saída durante a instalação..."
        if ufw default allow outgoing >/dev/null 2>&1; then
            SAIDA_LIBERADA=1
        fi
    fi
}

restaurar_saida() {
    if [ "${SAIDA_LIBERADA}" -eq 1 ]; then
        ufw default deny outgoing >/dev/null 2>&1 || true
        SAIDA_LIBERADA=0
        log "Política de saída do UFW restaurada (deny outgoing)."
    fi
}

perguntar_ssh() {
    if ufw status 2>/dev/null | grep -q "Status: active"; then
        return 0
    fi
    local porta
    porta=$(ss -tlnp 2>/dev/null | awk '/sshd/ {n=split($4,a,":"); print a[n]; exit}')
    porta="${porta:-22}"

    echo ""
    warn "O RRFS ativa o UFW com política 'deny incoming' e 'deny outgoing'."
    warn "Se você administra este servidor por SSH, novas conexões seriam bloqueadas."
    read -rp "  Liberar SSH (${porta}/tcp) no UFW agora? [s/N]: " r
    if [[ "${r}" =~ ^[Ss]$ ]]; then
        if ufw allow "${porta}/tcp" >/dev/null 2>&1; then
            log "Regra criada: allow ${porta}/tcp"
        else
            warn "Não foi possível criar a regra (ufw instalado?)."
        fi
    fi
}

testar_libtox() {
    local py="${VENV_DIR}/bin/python3"
    [ -x "${py}" ] || py="python3"
    "${py}" - <<'PYEOF'
import ctypes, ctypes.util, sys
nomes = ["libtoxcore.so", "libtoxcore.so.2", "libtoxcore.so.1", "libtoxcore.so.0"]
p = ctypes.util.find_library("toxcore")
if p:
    nomes.insert(0, p)
for n in nomes:
    try:
        lib = ctypes.CDLL(n)
        for s in ("tox_new", "tox_bootstrap", "tox_add_tcp_relay",
                  "tox_friend_add_norequest", "tox_friend_send_lossless_packet",
                  "tox_self_get_address", "tox_get_savedata"):
            getattr(lib, s)
        print(n)
        sys.exit(0)
    except (OSError, AttributeError):
        continue
sys.exit(1)
PYEOF
}

compilar_libtoxcore() {
    local build log_build rc
    build=$(mktemp -d /tmp/toxcore-build.XXXXXX) || return 1
    log_build="${build}/build.log"

    info "Instalando dependências de compilação..."
    if ! DEBIAN_FRONTEND=noninteractive apt-get install -y \
        build-essential cmake pkg-config git libsodium-dev ca-certificates; then
        erro "Falha ao instalar dependências de compilação."
        rm -rf "${build}"
        return 1
    fi

    info "Baixando e compilando c-toxcore (pode levar alguns minutos)..."
    (
        set -e
        cd "${build}"
        git clone --depth 1 --recurse-submodules --shallow-submodules \
            https://github.com/TokTok/c-toxcore.git
        cd c-toxcore
        mkdir _build
        cd _build
        cmake .. -DCMAKE_BUILD_TYPE=Release \
            -DBUILD_TOXAV=OFF -DBOOTSTRAP_DAEMON=OFF \
            -DENABLE_SHARED=ON -DENABLE_STATIC=OFF \
            -DUNITTEST=OFF -DAUTOTEST=OFF
        make -j"$(nproc)"
        make install
    ) > "${log_build}" 2>&1
    rc=$?

    if [ "${rc}" -ne 0 ]; then
        erro "Falha na compilação do c-toxcore. Últimas linhas do log:"
        tail -25 "${log_build}"
        cp -f "${log_build}" /root/toxcore-build.log 2>/dev/null && \
            info "Log completo salvo em /root/toxcore-build.log"
        rm -rf "${build}"
        return 1
    fi

    ldconfig
    rm -rf "${build}"
    return 0
}

instalar_libtoxcore() {
    titulo "Verificando libtoxcore (necessária para o Tox)..."

    if libtox_presente && testar_libtox >/dev/null 2>&1; then
        log "libtoxcore já instalada e compatível."
        return 0
    fi

    info "Tentando instalar via APT (libtoxcore2 / libtoxcore-dev)..."
    if DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
        libtoxcore2 libtoxcore-dev >/dev/null 2>&1; then
        ldconfig
        if testar_libtox >/dev/null 2>&1; then
            log "libtoxcore instalada via APT."
            return 0
        fi
        warn "Pacote APT instalado, mas a biblioteca não passou no teste."
    else
        warn "Pacote APT indisponível nesta versão do Debian."
    fi

    warn "Compilando do código-fonte..."
    if ! compilar_libtoxcore; then
        erro "Não foi possível instalar a libtoxcore."
        warn "O RRFS funciona sem ela, mas o módulo Tox ficará indisponível."
        return 1
    fi

    if testar_libtox >/dev/null 2>&1; then
        log "libtoxcore compilada e instalada com sucesso."
        return 0
    fi
    erro "Compilou, mas a biblioteca não carregou via Python."
    return 1
}

verificar_venv() {
    titulo "Verificando ambiente virtual Python..."

    if [ ! -x "${VENV_DIR}/bin/python3" ]; then
        info "Criando ambiente virtual em ${VENV_DIR}..."
        rm -rf "${VENV_DIR}"
        if ! python3 -m venv "${VENV_DIR}"; then
            erro "Falha ao criar o ambiente virtual (python3-venv instalado?)."
            return 1
        fi
        log "Ambiente virtual criado."
    else
        log "Ambiente virtual encontrado: ${VENV_DIR}"
    fi

    # shellcheck disable=SC1091
    source "${VENV_DIR}/bin/activate"

    info "Atualizando pip..."
    pip install --upgrade pip -q >/dev/null 2>&1 || warn "Não foi possível atualizar o pip."
    log "Ambiente virtual ativo."
    return 0
}

verificar_dep_sistema() {
    titulo "Verificando dependências do sistema..."
    apt-get update -qq >/dev/null 2>&1 && log "Lista de pacotes atualizada." \
        || warn "apt-get update falhou (sem internet?). Tentando continuar."

    # network-manager: troca automática Wi-Fi/cabo | needrestart: atualiza sem reiniciar
    # apparmor*: proteção de processos | udev: bloqueio USB/teclado/mouse/vídeo
    local pacotes=(python3 python3-pip python3-venv openssl ufw iproute2 curl iputils-ping
                   iptables procps logrotate ca-certificates network-manager wireless-tools
                   needrestart apparmor apparmor-utils udev cron openssh-server cryptsetup sudo)
    local instalar=() pkg
    for pkg in "${pacotes[@]}"; do
        dpkg -s "${pkg}" >/dev/null 2>&1 || instalar+=("${pkg}")
    done
    if [ ${#instalar[@]} -gt 0 ]; then
        info "Instalando: ${instalar[*]}"
        DEBIAN_FRONTEND=noninteractive apt-get install -y "${instalar[@]}" \
            || { erro "Falha ao instalar: ${instalar[*]}"; return 1; }
    fi
    log "Dependências do sistema OK."
}

# NetworkManager precisa administrar as placas (Debian usa ifupdown por padrão)
configurar_networkmanager() {
    titulo "Configurando NetworkManager..."
    local conf=/etc/NetworkManager/NetworkManager.conf
    if [ -f "${conf}" ] && grep -q '^managed=false' "${conf}"; then
        sed -i 's/^managed=false/managed=true/' "${conf}"
        warn "NetworkManager passou a administrar as interfaces do /etc/network/interfaces."
    fi
    systemctl enable --now NetworkManager >/dev/null 2>&1 || warn "NetworkManager não iniciou."
    if grep -qE '^(auto|allow-hotplug) (eth|en|wl)' /etc/network/interfaces 2>/dev/null; then
        warn "Há interfaces em /etc/network/interfaces. Para o failover Wi-Fi/cabo funcionar,"
        warn "comente-as ali (o NetworkManager cuidará delas) antes de reiniciar a rede."
    fi
}

verificar_bibliotecas() {
    titulo "Instalando/verificando bibliotecas Python..."
    # shellcheck disable=SC1091
    source "${VENV_DIR}/bin/activate"
    pip install -q -r "${SOURCE_DIR}/requirements.txt" || { erro "Falha no pip."; return 1; }
    log "Bibliotecas Python OK."
}

copiar_arquivos() {
    titulo "Copiando arquivos..."
    mkdir -p "${INSTALL_DIR}/modulos" "${DADOS_DIR}/logs" "${DADOS_DIR}/tox"
    cp -f "${SOURCE_DIR}/rrfs_servidor.py" "${SOURCE_DIR}/requirements.txt" "${INSTALL_DIR}/"
    cp -f "${SOURCE_DIR}/modulos/"*.py "${INSTALL_DIR}/modulos/"
    chmod 755 "${INSTALL_DIR}/rrfs_servidor.py"
    find "${INSTALL_DIR}/modulos" -name '*.py' -exec chmod 644 {} \;
    chmod 700 "${DADOS_DIR}"
    # legado v2/v3: painel web, HTTPS, Tor e DNS removidos
    rm -rf "${INSTALL_DIR}/templates" "${INSTALL_DIR}/app.py" "${DADOS_DIR}/ssl" \
           "${INSTALL_DIR}/modulos/tor_manager.py" "${INSTALL_DIR}/modulos/dns_seguro.py" \
           "${INSTALL_DIR}/modulos/conexao.py"
    log "Arquivos copiados para ${INSTALL_DIR}"
}

criar_servico() {
    titulo "Criando serviço systemd..."
    cat > "${SERVICE_FILE}" << EOF
[Unit]
Description=RRFS Servidores - Acesso remoto via Tox e protecao do Debian
After=network.target ufw.service NetworkManager.service
StartLimitIntervalSec=0

[Service]
Type=simple
User=root
Group=root
WorkingDirectory=${INSTALL_DIR}
ExecStart=${VENV_DIR}/bin/python3 ${INSTALL_DIR}/rrfs_servidor.py
Restart=always
RestartSec=10
StandardOutput=null
StandardError=append:${LOG_FILE}
SyslogIdentifier=rrfs-servidores
Environment=PYTHONUNBUFFERED=1
Environment=PYTHONPATH=${INSTALL_DIR}

[Install]
WantedBy=multi-user.target
EOF
    cat > /etc/logrotate.d/rrfs-servidores << EOF
${DADOS_DIR}/logs/*.log {
    weekly
    rotate 4
    compress
    missingok
    notifempty
    copytruncate
}
EOF
    systemctl daemon-reload
    systemctl enable "${SERVICE_NAME}" --quiet 2>/dev/null || true
    log "Serviço ${SERVICE_NAME} criado e habilitado."
}

mostrar_id() {
    if [ ! -s "${ID_FILE}" ] && systemctl is-active --quiet "${SERVICE_NAME}"; then
        info "Aguardando o servidor gerar o ID Tox..."
        for _ in $(seq 1 30); do [ -s "${ID_FILE}" ] && break; sleep 1; done
    fi
    if [ ! -s "${ID_FILE}" ]; then
        erro "ID Tox indisponível. Veja: sudo bash instalar.sh logs"; return 1
    fi
    local id; id="$(cat "${ID_FILE}")"
    echo -e "\n${CIANO}══════════════════════════════════════════════════════════════${RESET}"
    echo -e "${BRANCO}  ID RRFS DO SERVIDOR (204 caracteres: cole inteiro no RRFS Cliente → login)${RESET}"
    echo -e "${CIANO}══════════════════════════════════════════════════════════════${RESET}\n"
    echo -e "${VERDE}${id}${RESET}\n"
    warn "Este ID contém a chave da 2ª camada de criptografia: trate como SENHA."
    if python3 -c "import json,sys;c=json.load(open('${DADOS_DIR}/tox/config.json'));sys.exit(0 if c.get('primeiro_acesso_feito') else 1)" 2>/dev/null; then
        warn "O primeiro cliente JÁ foi pareado. Novos clientes precisam de aprovação"
        warn "no cliente já autorizado (aba Clientes)."
    else
        warn "O PRIMEIRO cliente que usar este ID será aceito AUTOMATICAMENTE (uma única vez)."
        warn "Pareie logo, antes de divulgar o ID a qualquer pessoa."
    fi
}

iniciar_servico() {
    titulo "Iniciando serviço..."
    systemctl restart "${SERVICE_NAME}"
    sleep 3
    if systemctl is-active --quiet "${SERVICE_NAME}"; then log "Serviço em execução."
    else erro "O serviço não iniciou."; tail -20 "${LOG_FILE}" 2>/dev/null; return 1; fi
}

instalar_ou_atualizar() {
    local modo="$1"
    verificar_origem || exit 1
    if [ "${modo}" = "atualizar" ] && ! sistema_instalado; then
        erro "Sistema não está instalado. Use: instalar"; exit 1
    fi
    if systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
        systemctl stop "${SERVICE_NAME}"
    fi
    # sem isso apt/git/pip falham: a saída do UFW fica negada
    liberar_saida_temporaria
    trap restaurar_saida EXIT

    verificar_dep_sistema || exit 1
    [ "${modo}" = "instalar" ] && perguntar_ssh
    configurar_networkmanager
    instalar_libtoxcore || warn "Sem libtoxcore o acesso remoto NÃO funciona."
    mkdir -p "${INSTALL_DIR}"
    verificar_venv || exit 1
    verificar_bibliotecas || exit 1
    copiar_arquivos
    criar_servico
    restaurar_saida
    iniciar_servico || exit 1
    mostrar_id
    echo ""
    log "Concluído. Para rever o ID RRFS depois:  sudo bash instalar.sh id"
    warn "Atualizações automáticas NÃO reiniciam o servidor (disco LUKS)."
}

desinstalar() {
    sistema_instalado || { warn "Não está instalado."; return; }
    read -rp "  Remover o RRFS Servidores (mantém o UFW ligado)? [s/N]: " r
    [[ "${r}" =~ ^[Ss]$ ]] || return
    systemctl disable --now "${SERVICE_NAME}" 2>/dev/null
    rm -f "${SERVICE_FILE}" /etc/logrotate.d/rrfs-servidores /etc/cron.d/rrfs-updates \
          /etc/udev/rules.d/99-rrfs-hardware.rules /etc/modprobe.d/rrfs-usb-storage.conf \
          /etc/systemd/system/rrfs-hardware.service /etc/default/grub.d/rrfs-usb.cfg
    systemctl daemon-reload; udevadm control --reload-rules 2>/dev/null
    read -rp "  Apagar também os dados (identidade Tox, regras, redes)? [s/N]: " r
    if [[ "${r}" =~ ^[Ss]$ ]]; then rm -rf "${INSTALL_DIR}"; else rm -rf "${INSTALL_DIR}/venv"; fi
    log "Removido. Proteções físicas (USB/teclado/vídeo) voltam ao normal no próximo boot."
}

menu() {
    echo -e "${CIANO}${BRANCO}  RRFS Servidores v4.2${RESET}"
    if sistema_instalado; then echo "  Instalado: $(systemctl is-active ${SERVICE_NAME} 2>/dev/null)"; else echo "  Não instalado."; fi
    echo "  1) Instalar        4) Ver ID RRFS"
    echo "  2) Atualizar       5) Logs de erro"
    echo "  3) Status          6) Desinstalar      0) Sair"
    read -rp "  Opção: " o
    case "${o}" in
        1) instalar_ou_atualizar instalar ;; 2) instalar_ou_atualizar atualizar ;;
        3) systemctl status "${SERVICE_NAME}" --no-pager ;; 4) mostrar_id ;;
        5) tail -n 60 "${LOG_FILE}" ;; 6) desinstalar ;; *) exit 0 ;;
    esac
}

verificar_root
case "${1:-}" in
    instalar)    instalar_ou_atualizar instalar ;;
    atualizar)   instalar_ou_atualizar atualizar ;;
    id)          mostrar_id ;;
    status)      systemctl status "${SERVICE_NAME}" --no-pager ;;
    logs)        tail -n 80 "${LOG_FILE}" ;;
    desinstalar) desinstalar ;;
    *)           menu ;;
esac
