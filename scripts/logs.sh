#!/usr/bin/env bash
# Mostra o que um defensor veria nos registos dos alvos.
#
# Uso:  ./scripts/logs.sh dvwa    pedidos ao formulário no access.log do Apache
#       ./scripts/logs.sh ssh     falhas de autenticação no auth.log
#       ./scripts/logs.sh f2b     estado do fail2ban (IPs bloqueados)
#
# Nota: o grep termina com erro quando não encontra nada; o "|| true" evita
# que o script pare sem mostrar o resto (por exemplo, antes do primeiro ataque).
set -uo pipefail

case "${1:-}" in
  dvwa)
    REG=$(docker exec dvwa grep "/vulnerabilities/brute/" /var/log/apache2/access.log || true)
    if [ -z "$REG" ]; then
      echo "[lab] Ainda não há pedidos ao formulário. Corre primeiro um ataque (scripts/dvwa-hydra.sh)."
      exit 0
    fi
    echo "[lab] Total de pedidos ao formulário: $(echo "$REG" | wc -l)"
    echo "[lab] Últimos 10 pedidos:"
    echo "$REG" | tail -n 10
    echo "[lab] Pedidos por endereço de origem e User-Agent:"
    echo "$REG" | awk -F'"' '{split($1,a," "); print a[1], "|", $6}' | sort | uniq -c
    ;;
  ssh)
    echo "[lab] Autenticações SSH (falhas e sucessos):"
    docker exec ssh-alvo grep -E "Failed password|Invalid user|Accepted password" /var/log/auth.log | tail -n 20 || true
    ;;
  f2b)
    docker exec ssh-alvo fail2ban-client status sshd
    ;;
  *)
    echo "Uso: $0 dvwa|ssh|f2b" >&2; exit 1 ;;
esac
