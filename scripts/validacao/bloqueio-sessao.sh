#!/usr/bin/env bash
# Mede o efeito do bloqueio da sessão PHP no nível Medium (sleep(2) em cada falha).
#
# Em cada repetição enviam-se DOIS pedidos simultâneos com uma palavra-passe errada:
#   mesma_sessao     - os dois com o mesmo PHPSESSID (o PHP serializa-os: ~4 s esperados)
#   sessoes_distintas - cada um com o seu PHPSESSID (em paralelo: ~2 s esperados)
# Mede-se o tempo desde o envio até à chegada da última resposta. As condições alternam
# em cada repetição, para que uma variação do sistema não afete só uma delas.
#
# Uso:  ./scripts/validacao/bloqueio-sessao.sh [N]     (N por omissão: 5)
# Resultado: resultados/validacao/bloqueio-sessao.csv e o resumo estatístico no ecrã
#            (também em resultados/validacao/bloqueio-sessao.txt)
set -uo pipefail
source "$(dirname "$0")/comum.sh"
N="${1:-5}"
CSV="$VAL/bloqueio-sessao.csv"
URL="$DVWA_URL/vulnerabilities/brute/?username=admin&password=errada-teste&Login=Login"

S1=$(login_dvwa) || exit 1
S2=$(login_dvwa) || exit 1
[ "$S1" != "$S2" ] || { echo "[lab] ERRO: as duas sessões são iguais" >&2; exit 1; }

um_pedido() {   # um_pedido <sessão> <ficheiro>: grava a resposta para confirmar o nível Medium
  curl -s -b "PHPSESSID=$1; security=medium" -o "$2" "$URL"
}

medir() {       # medir <sessão A> <sessão B>: tempo até às duas respostas
  local a b t0 t1 ok
  a=$(mktemp); b=$(mktemp)
  t0=$(segundos)
  um_pedido "$1" "$a" & um_pedido "$2" "$b" &
  wait
  t1=$(segundos)
  ok=0; grep -q "Username and/or password incorrect" "$a" && grep -q "Username and/or password incorrect" "$b" && ok=1
  rm -f "$a" "$b"
  awk -v a="$t0" -v b="$t1" -v ok="$ok" 'BEGIN{printf "%.3f,%d", b-a, ok}'
}

echo "condicao,repeticao,tempo_s,respostas_validas" > "$CSV"
for i in $(seq 1 "$N"); do
  if [ $((i % 2)) -eq 1 ]; then ordem="mesma distintas"; else ordem="distintas mesma"; fi
  for c in $ordem; do
    if [ "$c" = mesma ]; then r=$(medir "$S1" "$S1"); nome=mesma_sessao
    else r=$(medir "$S1" "$S2"); nome=sessoes_distintas; fi
    echo "$nome,$i,$r" | tee -a "$CSV"
    sleep 1
  done
done
{
  echo "== $(agora) | N=$N por condição | dois pedidos simultâneos com palavra-passe errada (Medium)"
  estatisticas "$CSV" condicao tempo_s
  echo "Respostas sem a mensagem de erro do Medium: $(awk -F, 'NR>1 && $4!=1' "$CSV" | wc -l) (deve ser 0)"
} | tee "$VAL/bloqueio-sessao.txt"
