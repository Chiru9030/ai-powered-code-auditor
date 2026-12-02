#!/usr/bin/env bash
set -euo pipefail

# Provision AI-Powered Code Auditor v1.0.0 on Ubuntu 24.04 / Debian VM with systemd
APP_DIR="/opt/ai-powered-code-auditor"
sudo mkdir -p "${APP_DIR}/data"
sudo cp -r . "${APP_DIR}/app"
cd "${APP_DIR}/app"

python3 -m venv "${APP_DIR}/venv"
"${APP_DIR}/venv/bin/pip" install --no-cache-dir -r requirements.txt

if [ ! -f "${APP_DIR}/.env" ]; then
  cp .env.example "${APP_DIR}/.env"
  sed -i "s|DATA_DIR=./data|DATA_DIR=${APP_DIR}/data|" "${APP_DIR}/.env"
fi

sudo tee /etc/systemd/system/ai-powered-code-auditor.service >/dev/null <<EOF
[Unit]
Description=AI-Powered Code Auditor v1.0.0
After=network.target

[Service]
Type=simple
WorkingDirectory=${APP_DIR}/app
EnvironmentFile=${APP_DIR}/.env
ExecStart=${APP_DIR}/venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000
Restart=always
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=${APP_DIR}/data

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now ai-powered-code-auditor.service
echo "ai-powered-code-auditor active on port 8000"
