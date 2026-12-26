#!/usr/bin/env bash
# Repete um ensaio N vezes e regista, para cada execução: tempo real, tentativas,
# resultado e janela temporal (UTC). Guarda a saída do Hydra (com o PHPSESSID
# anonimizado) e, nos ensaios SSH, o auth.log e o fail2ban.log de cada execução.
#
# Uso (na raiz do repositório):
#   export PHPSESSID=<valor>              # só para c1, c2 e c3
#   ./scripts/repeticoes.sh c1|c2|c3|c4a|c4b [N]     (N por omissão: 5)
#   ./scripts/repeticoes.sh recalcular    # refaz tempos.csv a partir dos .txt
#
# Resultados em resultados/repeticoes/: tempos.csv, janelas.csv e um .txt por execução.
set -uo pipefail
export LC_ALL=C          # ponto decimal em awk/printf, independentemente da língua do sistema

DIR=resultados/repeticoes
CAB="ensaio,execucao,real_s,tentativas,resultado"

# Lê a saída de uma execução e escreve a linha do CSV (vazio se o Hydra não correu).
resumo() {
  local out="$1" ensaio="$2" i="$3" real seg tent res
  real=$(grep -E '^real' "$out" | awk '{print $2}')            # ex.: 2m31,550s
  [ -n "$real" ] && grep -q '\[ATTEMPT\]' "$out" || return 1
  seg=$(echo "$real" | tr ',' '.' | awk -Fm '{sub("s","",$2); printf "%.3f", $1*60+$2}')
  tent=$(grep -c '\[ATTEMPT\]' "$out")
  res=$(grep -E '^\[[0-9]+\]\[' "$out" | head -n 1 | sed -E 's/.*login: *([^ ]+) +password: *(.*)$/\1\/\2/')
  [ -n "$res" ] || res="nenhuma"
  echo "${ensaio},${i},${seg},${tent},${res}"
}

if [ "${1:-}" = recalcular ]; then
  echo "$CAB" > "$DIR/tempos.csv"
  for f in $(ls "$DIR"/*.txt | sort -V); do
    b=$(basename "$f" .txt); e=${b%-*}; n=${b##*-}
    resumo "$f" "$e" "$n" >> "$DIR/tempos.csv" || echo "[lab] aviso: $f sem execução válida" >&2
  done
  cat "$DIR/tempos.csv"; exit 0
fi

ENSAIO="${1:?Indique o ensaio: c1, c2, c3, c4a, c4b ou recalcular}"
N="${2:-5}"
mkdir -p "$DIR"
[ -f "$DIR/tempos.csv" ]  || echo "$CAB" > "$DIR/tempos.csv"
[ -f "$DIR/janelas.csv" ] || echo "ensaio,execucao,inicio,fim" > "$DIR/janelas.csv"

for i in $(seq 1 "$N"); do
  OUT="$DIR/${ENSAIO}-${i}.txt"
  rm -f hydra.restore     # sem isto, o Hydra espera 10 s antes de começar
  case "$ENSAIO" in
    c4a) docker compose up -d --force-recreate ssh > /dev/null 2>&1; sleep 5 ;;
    c4b) FAIL2BAN=1 docker compose up -d --force-recreate ssh > /dev/null 2>&1; sleep 8 ;;
  esac
  echo "[lab] ${ENSAIO}: execução ${i} de ${N}..."
  INICIO=$(date -u +%Y-%m-%dT%H:%M:%S.%6N+00:00)
  case "$ENSAIO" in
    c1)  ./scripts/dvwa-hydra.sh low    > "$OUT" 2>&1 ;;
    c2)  ./scripts/dvwa-hydra.sh medium > "$OUT" 2>&1 ;;
    c3)  ./scripts/dvwa-hydra.sh high   > "$OUT" 2>&1 ;;
    c4a|c4b) ./scripts/ssh-spray.sh     > "$OUT" 2>&1 ;;
    *) echo "Ensaio inválido: $ENSAIO" >&2; exit 1 ;;
  esac
  FIM=$(date -u +%Y-%m-%dT%H:%M:%S.%6N+00:00)
  sed -i 's/PHPSESSID=[^;: ]*/PHPSESSID=<anonimizado>/g' "$OUT"

  if [ "$ENSAIO" = c4a ] || [ "$ENSAIO" = c4b ]; then
    docker exec ssh-alvo cat /var/log/auth.log > "$DIR/${ENSAIO}-${i}-auth.log" 2>/dev/null || true
    docker exec ssh-alvo sh -c 'cat /var/log/fail2ban.log 2>/dev/null' > "$DIR/${ENSAIO}-${i}-fail2ban.log" || true
  fi

  if ! LINHA=$(resumo "$OUT" "$ENSAIO" "$i"); then
    echo "[lab] ERRO: o Hydra não chegou a correr. Últimas linhas de $OUT:" >&2
    tail -n 5 "$OUT" >&2
    echo "[lab] Nada foi gravado em tempos.csv para esta execução. Corrige o erro e volta a correr." >&2
    rm -f "$OUT"
    exit 1
  fi
  echo "$LINHA" >> "$DIR/tempos.csv"
  echo "${ENSAIO},${i},${INICIO},${FIM}" >> "$DIR/janelas.csv"
  echo "[lab]   ${LINHA}"
done

if [ "$ENSAIO" = c4b ]; then
  docker compose up -d --force-recreate ssh > /dev/null 2>&1   # repõe o SSH sem fail2ban
  echo "[lab] Contentor Docker SSH reposto sem fail2ban."
fi