#!/usr/bin/env bash
set -euo pipefail

# Idempotent Ubuntu 24.04 bootstrap for a single-node 1 GB RAM inbound SMTP ingress host.
# Expects `/etc/nulvey-smtp/env` (chmod 640 root:nulvey-smtp) and `/opt/nulvey-smtp/server.mjs` to be uploaded.

SMTP_HOSTNAME="${SMTP_HOSTNAME:-mx.nulvey.nexatools.in}"
CERT_EMAIL="${CERT_EMAIL:-support@nulvey.nexatools.in}"

echo "[1/7] Configuring 2 GB swapfile (OOM shield for 1 GB RAM)..."
if ! swapon --show | grep -q '/swapfile'; then
  fallocate -l 2G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=2048
  chmod 600 /swapfile
  mkswap /swapfile
  swapon /swapfile
  grep -q '/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi
cat >/etc/sysctl.d/99-nulvey-smtp.conf <<'SYSCTL'
vm.swappiness=10
net.ipv4.tcp_syncookies=1
net.ipv4.tcp_max_syn_backlog=2048
net.core.somaxconn=512
net.ipv4.conf.all.rp_filter=1
net.ipv4.conf.default.rp_filter=1
SYSCTL
sysctl --system >/dev/null

echo "[2/7] Installing Node.js 22 LTS, certbot, ufw, fail2ban, and unattended-upgrades..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ca-certificates curl gnupg ufw fail2ban certbot unattended-upgrades libcap2-bin >/dev/null
dpkg-reconfigure -f noninteractive unattended-upgrades >/dev/null || true

if ! command -v node >/dev/null 2>&1 || [ "$(node -v | sed 's/^v//' | cut -d. -f1)" -lt 22 ]; then
  curl -fsSL https://deb.nodesource.com/setup_22.x | bash - >/dev/null
  apt-get install -y -qq nodejs >/dev/null
fi

echo "[3/7] Creating unprivileged nulvey-smtp user and dirs..."
id -u nulvey-smtp >/dev/null 2>&1 || useradd --system --home /opt/nulvey-smtp --shell /usr/sbin/nologin nulvey-smtp
mkdir -p /opt/nulvey-smtp /etc/nulvey-smtp /etc/nulvey-smtp/tls
chown -R root:nulvey-smtp /opt/nulvey-smtp /etc/nulvey-smtp
chmod 750 /etc/nulvey-smtp /etc/nulvey-smtp/tls
if [ -f /etc/nulvey-smtp/env ]; then
  chown root:nulvey-smtp /etc/nulvey-smtp/env
  chmod 640 /etc/nulvey-smtp/env
fi

echo "[4/7] Configuring UFW firewall (22, 25, 80 only)..."
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw allow 22/tcp >/dev/null
ufw allow 25/tcp >/dev/null
ufw allow 80/tcp >/dev/null
ufw --force enable >/dev/null

echo "[5/7] Issuing / verifying Let's Encrypt TLS cert for ${SMTP_HOSTNAME}..."
if [ ! -f "/etc/letsencrypt/live/${SMTP_HOSTNAME}/fullchain.pem" ]; then
  certbot certonly --standalone --non-interactive --agree-tos \
    -m "${CERT_EMAIL}" -d "${SMTP_HOSTNAME}" --preferred-challenges http || true
fi

cat >/etc/letsencrypt/renewal-hooks/deploy/nulvey-smtp-tls.sh <<HOOK
#!/usr/bin/env bash
set -euo pipefail
SRC="/etc/letsencrypt/live/${SMTP_HOSTNAME}"
if [ -f "\$SRC/fullchain.pem" ] && [ -f "\$SRC/privkey.pem" ]; then
  cp "\$SRC/fullchain.pem" /etc/nulvey-smtp/tls/fullchain.pem
  cp "\$SRC/privkey.pem" /etc/nulvey-smtp/tls/privkey.pem
  chown root:nulvey-smtp /etc/nulvey-smtp/tls/fullchain.pem /etc/nulvey-smtp/tls/privkey.pem
  chmod 640 /etc/nulvey-smtp/tls/fullchain.pem /etc/nulvey-smtp/tls/privkey.pem
fi
HOOK
chmod 755 /etc/letsencrypt/renewal-hooks/deploy/nulvey-smtp-tls.sh
/etc/letsencrypt/renewal-hooks/deploy/nulvey-smtp-tls.sh || true

echo "[6/7] Installing hardened systemd service..."
cat >/etc/systemd/system/nulvey-smtp.service <<'UNIT'
[Unit]
Description=Nulvey Zero-Disk Streaming SMTP Ingress
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=nulvey-smtp
Group=nulvey-smtp
EnvironmentFile=/etc/nulvey-smtp/env
Environment=NODE_ENV=production
ExecStart=/usr/bin/node /opt/nulvey-smtp/server.mjs
Restart=always
RestartSec=3
MemoryHigh=384M
MemoryMax=512M
TasksMax=64
LimitNOFILE=4096
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
StandardOutput=journal
StandardError=journal
SyslogIdentifier=nulvey-smtp

[Install]
WantedBy=multi-user.target
UNIT

# Keep journald disk footprint tiny so logs can never fill 40 GB SSD or store excess history
mkdir -p /etc/systemd/journald.conf.d
cat >/etc/systemd/journald.conf.d/nulvey-smtp.conf <<'JOURNAL'
[Journal]
SystemMaxUse=200M
MaxRetentionSec=14day
JOURNAL
systemctl restart systemd-journald || true

systemctl daemon-reload
systemctl enable nulvey-smtp >/dev/null
systemctl restart nulvey-smtp

echo "[7/7] Configuring fail2ban SSH jail..."
systemctl enable fail2ban >/dev/null 2>&1 || true
systemctl restart fail2ban >/dev/null 2>&1 || true

sleep 2
systemctl is-active nulvey-smtp
curl -fsS http://127.0.0.1:8085/healthz || true
echo ""
echo "Bootstrap complete."
