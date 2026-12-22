#!/usr/bin/env bash
set -euo pipefail

REPO="lexslim-coder/dns-warmup"
BRANCH="main"
INSTALL_DIR="/opt/dns-warmup"
SERVICE_NAME="dns-warmup"
SERVICE_USER="dns-warmup"

WARMUP_HOST=""
WARMUP_PORT="8088"
WARMUP_MAX_DOMAINS="300"
QUERYLOG_PATH="/opt/AdGuardHome/data/querylog.json"
ACTION="install"
NO_AUTH=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host)        WARMUP_HOST="$2"; shift 2 ;;
    --port)        WARMUP_PORT="$2"; shift 2 ;;
    --max-domains) WARMUP_MAX_DOMAINS="$2"; shift 2 ;;
    --querylog)    QUERYLOG_PATH="$2"; shift 2 ;;
    --branch)      BRANCH="$2"; shift 2 ;;
    --no-auth)     NO_AUTH=1; shift ;;
    --uninstall)   ACTION="uninstall"; shift ;;
    -h|--help)     echo "Usage: install.sh [--host IP] [--port PORT] [--max-domains N] [--querylog PATH] [--branch NAME] [--no-auth] [--uninstall]"; exit 0 ;;
    *) echo "Unknown arg: $1"; exit 1 ;;
  esac
done

[[ "${EUID}" -ne 0 ]] && { echo "Run with sudo"; exit 1; }

if [[ "${ACTION}" == "uninstall" ]]; then
  systemctl disable --now "${SERVICE_NAME}" 2>/dev/null || true
  rm -rf "/etc/systemd/system/${SERVICE_NAME}.service" "/etc/systemd/system/${SERVICE_NAME}.service.d" "${INSTALL_DIR}"
  userdel "${SERVICE_USER}" 2>/dev/null || true
  systemctl daemon-reload
  systemctl reset-failed 2>/dev/null || true
  echo "Removed ${SERVICE_NAME}"
  exit 0
fi

for cmd in curl python3 systemctl; do
  command -v "${cmd}" >/dev/null 2>&1 || { echo "Missing ${cmd}"; exit 1; }
done

if [[ -z "${WARMUP_HOST}" ]]; then
  WARMUP_HOST="$(ip -4 -o addr show dev awg0 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1 || true)"
  [[ -z "${WARMUP_HOST}" ]] && WARMUP_HOST="127.0.0.1"
fi

WARMUP_TOKEN=""
if [[ "${NO_AUTH}" -eq 0 ]]; then
  WARMUP_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
fi

RAW_URL="https://raw.githubusercontent.com/${REPO}/${BRANCH}/dns_warmup_vps.py"
TMP_FILE="$(mktemp)"
trap 'rm -f "${TMP_FILE}"' EXIT
curl -fsSL "${RAW_URL}" -o "${TMP_FILE}"

python3 - "${TMP_FILE}" "${WARMUP_HOST}" "${WARMUP_PORT}" "${WARMUP_MAX_DOMAINS}" "${QUERYLOG_PATH}" "${WARMUP_TOKEN}" << 'PYEOF'
import json, re, sys
path, host, port, max_dom, qlog, token = sys.argv[1:7]
src = open(path, "r", encoding="utf-8").read()
src = re.sub(r'^LISTEN_HOST\s*=\s*"[^"]*"', lambda _: f'LISTEN_HOST = {json.dumps(host)}', src, count=1, flags=re.M)
src = re.sub(r'^LISTEN_PORT\s*=\s*\d+', lambda _: f'LISTEN_PORT = {int(port)}', src, count=1, flags=re.M)
src = re.sub(r'^AUTH_TOKEN\s*=\s*"[^"]*"', lambda _: f'AUTH_TOKEN = {json.dumps(token)}', src, count=1, flags=re.M)
src = re.sub(r'^QUERYLOG_PATH\s*=\s*"[^"]*"', lambda _: f'QUERYLOG_PATH = {json.dumps(qlog)}', src, count=1, flags=re.M)
src = re.sub(r'^(\s*"max_domains":\s*)\d+', lambda m: f'{m.group(1)}{int(max_dom)}', src, count=1, flags=re.M)
compile(src, path, "exec")
open(path, "w", encoding="utf-8").write(src)
PYEOF

mkdir -p "${INSTALL_DIR}"
[[ -f "${INSTALL_DIR}/dns_warmup_vps.py" ]] && cp -a "${INSTALL_DIR}/dns_warmup_vps.py" "${INSTALL_DIR}/dns_warmup_vps.py.prev"
mv "${TMP_FILE}" "${INSTALL_DIR}/dns_warmup_vps.py"
chmod 755 "${INSTALL_DIR}/dns_warmup_vps.py"

# --- unprivileged service user ---
RUN_USER="root"
if id -u "${SERVICE_USER}" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "${SERVICE_USER}" 2>/dev/null; then
  RUN_USER="${SERVICE_USER}"
else
  echo "WARN: could not create user ${SERVICE_USER}, service will run as root"
fi
chown -R "${RUN_USER}:${RUN_USER}" "${INSTALL_DIR}"

# --- read access to AdGuard querylog via ACL (default ACL survives AGH log rotation) ---
QLOG_DIR="$(dirname "${QUERYLOG_PATH}")"
if [[ "${RUN_USER}" != "root" ]] && command -v setfacl >/dev/null 2>&1 && [[ -d "${QLOG_DIR}" ]]; then
  setfacl -R -m "u:${RUN_USER}:r-x" "${QLOG_DIR}" 2>/dev/null || true
  setfacl -d -m "u:${RUN_USER}:rw-" "${QLOG_DIR}" 2>/dev/null || true
fi

USER_LINE=""
if [[ "${RUN_USER}" != "root" ]]; then
  USER_LINE="User=${RUN_USER}
Group=${RUN_USER}"
fi

cat > "/etc/systemd/system/${SERVICE_NAME}.service" << UNIT
[Unit]
Description=DNS Warmup for AdGuard Home (VPS)
After=network-online.target AdGuardHome.service
Wants=AdGuardHome.service

[Service]
Type=simple
${USER_LINE}
ExecStart=/usr/bin/python3 ${INSTALL_DIR}/dns_warmup_vps.py
WorkingDirectory=${INSTALL_DIR}
Restart=always
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${INSTALL_DIR}
RestrictAddressFamilies=AF_INET AF_INET6
RestrictNamespaces=true
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable "${SERVICE_NAME}" >/dev/null
systemctl restart "${SERVICE_NAME}"
sleep 3
echo "Done: http://${WARMUP_HOST}:${WARMUP_PORT}"
if [[ -n "${WARMUP_TOKEN}" ]]; then
  echo "ACCESS TOKEN (save it, printed only once):"
  echo "    ${WARMUP_TOKEN}"
  echo "Also stored as AUTH_TOKEN in ${INSTALL_DIR}/dns_warmup_vps.py; the panel asks for it on first open."
else
  echo "WARN: --no-auth used, the panel API is unprotected."
fi
if [[ "${RUN_USER}" != "root" ]] && ! getfacl -p "${QUERYLOG_PATH}" 2>/dev/null | grep -q "user:${RUN_USER}"; then
  echo "HINT: if the panel shows 'Query Log: not active', grant read access:"
  echo "      setfacl -R -m u:${RUN_USER}:r-x ${QLOG_DIR} && setfacl -d -m u:${RUN_USER}:rw- ${QLOG_DIR}"
fi
systemctl is-active "${SERVICE_NAME}"
