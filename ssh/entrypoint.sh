#!/bin/bash
# Arranca o rsyslog, o sshd e, se FAIL2BAN=1, o fail2ban.
# Depois mostra o /var/log/auth.log, que fica visível em "docker logs ssh-alvo".
set -e

touch /var/log/auth.log
rsyslogd
/usr/sbin/sshd

if [ "${FAIL2BAN:-0}" = "1" ]; then
    mkdir -p /var/run/fail2ban
    rm -f /var/run/fail2ban/fail2ban.sock
    fail2ban-client start
    echo "[lab] fail2ban ATIVO (maxretry=5, findtime=10m, bantime=10m)"
else
    echo "[lab] fail2ban DESATIVADO"
fi

exec tail -F /var/log/auth.log
