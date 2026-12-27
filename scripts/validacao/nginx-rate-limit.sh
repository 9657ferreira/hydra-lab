#!/usr/bin/env bash
# Valida o defesa/nginx-rate-limit.conf com um Docker nginx temporário à frente da DVWA.
# O nginx fica na rede do laboratório (172.30.0.12) e publicado só em 127.0.0.1:8080.
#
# Testes:
#  N1 dez pedidos rápidos ao formulário: esperados 4 aceites (1 + burst 3) e 6 com 429;
#  N2 utilização legítima: seis pedidos ao formulário espaçados 13 s (abaixo de 5/min): todos aceites;
#  N3 páginas fora do formulário (index.php) logo a seguir a N1: não são limitadas;
#  N4 a mesma sessão continua a funcionar diretamente na DVWA (porta 80), sem o proxy.
# Nota: atrás do docker-proxy, todos os pedidos chegam ao nginx com o mesmo endereço
# (gateway 172.30.0.1); numa instalação real é preciso preservar o endereço do cliente.
#
# Uso:  ./scripts/validacao/nginx-rate-limit.sh       (imagem: nginx:alpine)
# Resultado: resultados/validacao/nginx-rate-limit.csv e nginx-rate-limit.txt
set -uo pipefail
source "$(dirname "$0")/comum.sh"
CSV="$VAL/nginx-rate-limit.csv"
PROXY=http://127.0.0.1:8080
docker rm -f lab-nginx > /dev/null 2>&1
docker run -d --name lab-nginx --network hydra-lab_lab --ip 172.30.0.12 -p 127.0.0.1:8080:80 \
  -v "$PWD/defesa/nginx-rate-limit.conf:/etc/nginx/conf.d/default.conf:ro" nginx:alpine > /dev/null || exit 1
trap 'docker rm -f lab-nginx > /dev/null 2>&1' EXIT
sleep 2
docker exec lab-nginx nginx -v 2>&1 | tee "$VAL/nginx-rate-limit.txt"
docker image inspect nginx:alpine --format 'imagem: {{index .RepoDigests 0}}' | tee -a "$VAL/nginx-rate-limit.txt"

SID=$(login_dvwa "$PROXY") || exit 1      # o login passa pelo proxy (location / sem limite)
sleep 13                                   # repõe a quota gasta no login
pedido() {  # pedido <teste> <n> <url>
  local r
  r=$(curl -s -o /dev/null -w '%{http_code}|%{time_total}' -b "PHPSESSID=$SID; security=low" "$3")
  echo "$1,$2,$(agora),${r%|*},${r#*|}" | tee -a "$CSV"
}
F="/vulnerabilities/brute/?username=admin&password=errada&Login=Login"
echo "teste,pedido,instante,codigo_http,tempo_s" > "$CSV"
for i in $(seq 1 10); do pedido N1 "$i" "$PROXY$F"; done
for i in 1 2 3; do pedido N3 "$i" "$PROXY/index.php"; done
sleep 60                                   # esvazia o balde antes do teste legítimo
for i in $(seq 1 6); do pedido N2 "$i" "$PROXY$F"; [ "$i" -lt 6 ] && sleep 13; done
pedido N4 1 "$DVWA_URL$F"
{
  echo "== $(agora) | rate=5r/m burst=3 nodelay"
  awk -F, 'NR>1{c[$1" "$4]++} END{for(k in c) print k": "c[k]}' "$CSV" | sort
  echo "== Registo de erros do nginx (pedidos limitados)"
  docker logs lab-nginx 2>&1 | grep -c 'limiting requests' | sed 's/^/linhas "limiting requests": /'
} | tee -a "$VAL/nginx-rate-limit.txt"
