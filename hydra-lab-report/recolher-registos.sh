#!/usr/bin/env bash
# Recolhe os registos dos contentores e do Suricata para a pasta dados/ (só ficheiros locais).
set -euo pipefail
mkdir -p dados
docker exec dvwa cat /var/log/apache2/access.log > dados/access.log || echo "[aviso] access.log indisponível"
docker exec ssh-alvo cat /var/log/auth.log > dados/auth.log || echo "[aviso] auth.log indisponível"
docker exec ssh-alvo sh -c 'cat /var/log/fail2ban.log 2>/dev/null' > dados/fail2ban.log || true
[ -f /tmp/suricata-lab/fast.log ] && cp /tmp/suricata-lab/fast.log dados/ || echo "[aviso] fast.log indisponível"
[ -f /tmp/suricata-lab/eve.json ] && cp /tmp/suricata-lab/eve.json dados/ || true
ls -l dados/