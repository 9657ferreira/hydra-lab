#!/usr/bin/env bash
# Funções comuns aos scripts de validação (incluir com: source scripts/validacao/comum.sh).
# Todos os pedidos vão para 127.0.0.1 (Dockers do laboratório).
export LC_ALL=C
VAL=resultados/validacao
mkdir -p "$VAL"

# Credenciais de origem da DVWA (as da instalação do laboratório; podem ser alteradas).
DVWA_USER="${DVWA_USER:-admin}"
DVWA_PASS="${DVWA_PASS:-password}"
DVWA_URL="${DVWA_URL:-http://127.0.0.1}"

agora() { date -u +%Y-%m-%dT%H:%M:%S.%6N+00:00; }
segundos() { date +%s.%N; }

# Inicia sessão na DVWA e escreve o PHPSESSID no stdout (não é gravado em ficheiro).
login_dvwa() {
  local base="${1:-$DVWA_URL}" jar tok sid
  jar=$(mktemp)
  tok=$(curl -s -c "$jar" -b "$jar" "$base/login.php" | grep -oE "name=.user_token. value=.[0-9a-f]+" | grep -oE "[0-9a-f]{16,}$")
  curl -s -c "$jar" -b "$jar" -o /dev/null \
    --data-urlencode "username=$DVWA_USER" --data-urlencode "password=$DVWA_PASS" \
    --data-urlencode "Login=Login" --data-urlencode "user_token=$tok" "$base/login.php"
  sid=$(awk '$6=="PHPSESSID"{print $7}' "$jar" | tail -n 1)
  rm -f "$jar"
  # Confirma que a sessão está autenticada (a página do formulário devolve 200, não 302).
  [ "$(curl -s -o /dev/null -w '%{http_code}' -b "PHPSESSID=$sid; security=low" "$base/vulnerabilities/brute/")" = 200 ] \
    || { echo "[lab] ERRO: não foi possível iniciar sessão na DVWA ($base)" >&2; return 1; }
  echo "$sid"
}

# Estatísticas de uma coluna numérica (média, mediana, desvio-padrão amostral, mínimo, máximo).
estatisticas() {   # uso: estatisticas ficheiro.csv coluna_grupo coluna_valor
  python3 - "$@" <<'EOF'
import csv, statistics, sys
path, gcol, vcol = sys.argv[1:4]
groups = {}
for r in csv.DictReader(open(path, encoding="utf-8")):
    groups.setdefault(r[gcol], []).append(float(r[vcol]))
print("%-20s %3s %8s %8s %8s %8s %8s" % (gcol, "n", "media", "mediana", "dp", "min", "max"))
for g, v in groups.items():
    dp = statistics.stdev(v) if len(v) > 1 else float("nan")
    print("%-20s %3d %8.3f %8.3f %8.3f %8.3f %8.3f" % (g, len(v), statistics.mean(v), statistics.median(v), dp, min(v), max(v)))
EOF
}
