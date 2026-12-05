#!/bin/sh
# Установка lw-server на Ubuntu/Debian. Запускати від root з каталогу репозиторію: sh deploy/install.sh
# Створює окремого користувача без оболонки, не чіпає інші сайти і налаштування сервера.
set -eu
PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"; export PATH
[ "$(id -u)" = 0 ] || { echo "Потрібен root"; exit 1; }
SRC="$(cd "$(dirname "$0")/.." && pwd)"
id lwsrv >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin lwsrv
mkdir -p /opt/lw-server /var/lib/lw-server
cp "$SRC/server.py" "$SRC/schedmsg.py" "$SRC/panel.html" /opt/lw-server/
chown -R root:root /opt/lw-server && chmod 755 /opt/lw-server && chmod 644 /opt/lw-server/server.py /opt/lw-server/schedmsg.py /opt/lw-server/panel.html
chown lwsrv:lwsrv /var/lib/lw-server && chmod 700 /var/lib/lw-server
if [ ! -f /etc/lw-server.json ]; then
  cp "$SRC/deploy/lw-server.json" /etc/lw-server.json
  chown root:lwsrv /etc/lw-server.json && chmod 640 /etc/lw-server.json
fi
cp "$SRC/deploy/lw-server.service" /etc/systemd/system/lw-server.service
systemctl daemon-reload
systemctl enable lw-server >/dev/null 2>&1
systemctl restart lw-server
sleep 1
systemctl --no-pager --lines=5 status lw-server | cat
echo
echo "Перевірка API:   $(curl -s http://127.0.0.1:8701/v1/ping)"
echo "Перевірка панелі: HTTP $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8702/)"
echo "Далі: задайте пароль адміністратора:  sudo -u lwsrv env LW_CONFIG=/etc/lw-server.json python3 /opt/lw-server/server.py set-admin"
