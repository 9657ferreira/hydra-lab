#!/usr/bin/env bash
# Valida o defesa/login-seguro.php (bloqueio temporário e atraso progressivo) dentro do
# Docker dvwa, com contas de teste próprias. A DVWA não é alterada: a página de teste fica
# em /var/www/html/lab-defesa/ e é removida no fim, com as tabelas de teste.
#
# Testes:
#  T1 autenticação legítima aceite (teste1, palavra-passe correta);
#  T2 cinco falhas seguidas: atrasos esperados de ~1, 2, 4, 8 e 8 s;
#  T3 a palavra-passe correta é recusada durante o bloqueio, sem atraso;
#  T4 outra conta (teste2) não é afetada;
#  T5 conta inexistente: o mesmo atraso que uma conta real (não revela a existência);
#  T6 passado o bloqueio (tempo simulado: last_failed recuado 16 min), a palavra-passe
#     correta volta a ser aceite e o contador volta a zero;
#  T7 oito pedidos errados em paralelo (teste3): esperado (revisão 1.2) contador = 5, oito
#     respostas RECUSADO com código 200 e nenhum erro 500 (na revisão 1.1: 6 erros 500, deadlock).
#
# Uso:  ./scripts/validacao/mitigacao-login.sh
# Resultado: resultados/validacao/mitigacao-login.csv e mitigacao-login.txt
set -uo pipefail
source "$(dirname "$0")/comum.sh"
CSV="$VAL/mitigacao-login.csv"
TXT="$VAL/mitigacao-login.txt"
URL="$DVWA_URL/lab-defesa/teste-login.php"
SENHA="Lab-Teste-$(date +%s)"      # palavra-passe de teste gerada em cada execução (não é gravada)

docker exec dvwa mkdir -p /var/www/html/lab-defesa
docker cp defesa/login-seguro.php dvwa:/var/www/html/lab-defesa/login-seguro.php
docker cp defesa/teste/teste-login.php dvwa:/var/www/html/lab-defesa/teste-login.php
# o docker cp mantém o dono e as permissões da VM: o Apache (www-data) tem de conseguir ler
docker exec dvwa sh -c 'chown -R root:root /var/www/html/lab-defesa && chmod 755 /var/www/html/lab-defesa && chmod 644 /var/www/html/lab-defesa/*.php'
docker exec dvwa php -r 'exit(extension_loaded("pdo_mysql") ? 0 : 1);' 2>/dev/null \
  || echo "[lab] aviso: não foi possível confirmar o pdo_mysql com o php da linha de comandos"
limpar() {
  curl -s -d acao=limpar "$URL" > /dev/null
  docker exec dvwa rm -rf /var/www/html/lab-defesa
}
trap limpar EXIT

r=$(curl -s -w '|HTTP %{http_code}' --data-urlencode acao=preparar --data-urlencode "senha=$SENHA" "$URL")
corpo=$(printf '%s' "${r%%|*}" | tr -d '\r\n')
if [ "$corpo" != preparado ]; then
  {
    echo "[lab] ERRO ao preparar: resposta '${r%%|*}' (${r##*|})"
    echo "== Versão do PHP e módulos PDO no Docker"
    docker exec dvwa php -v | head -n 1
    docker exec dvwa php -m | grep -iE 'pdo|mysql'
    echo "== Últimas linhas do registo de erros do Apache"
    docker exec dvwa sh -c 'tail -n 15 /var/log/apache2/error.log' 2>&1
    docker logs --tail 15 dvwa 2>&1 | grep -iE 'php|error|fatal' | tail -n 10
  } 2>&1 | tee "$VAL/mitigacao-login-erro.txt" >&2
  exit 1
fi

echo "teste,pedido,utilizador,palavra_passe,resposta,tempo_s,codigo_http" > "$CSV"
tentar() {   # tentar <teste> <pedido> <utilizador> <certa|errada>
  local p="errada-$RANDOM" res
  [ "$4" = certa ] && p="$SENHA"
  # a resposta termina com uma quebra de linha: o tempo e o código vão numa linha própria, a última
  res=$(curl -s -w '\n%{time_total},%{http_code}' --data-urlencode "username=$3" --data-urlencode "password=$p" "$URL")
  echo "$1,$2,$3,$4,$(echo "$res" | head -n 1 | tr -d '\r'),$(echo "$res" | tail -n 1)" | tee -a "$CSV"
}
estado() { curl -s --data-urlencode acao=estado --data-urlencode "username=$1" "$URL"; }

tentar T1 1 teste1 certa
for i in 1 2 3 4 5; do tentar T2 "$i" teste1 errada; done
tentar T3 1 teste1 certa
tentar T4 1 teste2 certa
for i in 1 2 3; do tentar T5 "$i" naoexiste errada; done
curl -s -d acao=envelhecer -d minutos=16 -d username=teste1 "$URL" > /dev/null
tentar T6 1 teste1 certa
echo "T6 estado do contador: $(estado teste1)" | tee -a "$TXT.tmp"
PAR=$(mktemp -d)
E0=$(docker exec dvwa sh -c 'wc -l < /var/log/apache2/error.log')   # só os erros deste teste
for i in $(seq 1 8); do   # cada pedido escreve o seu ficheiro: resposta, tempo e código
  curl -s -o "$PAR/$i.corpo" -w '%{time_total},%{http_code}' --data-urlencode username=teste3 \
       --data-urlencode "password=errada-$i" "$URL" > "$PAR/$i.meta" &
done
wait
echo "T7 contador após 8 pedidos paralelos: $(estado teste3)" | tee -a "$TXT.tmp"
echo "T7 respostas (pedido,resposta,tempo_s,codigo_http):" | tee -a "$TXT.tmp"
for i in $(seq 1 8); do
  echo "  $i,$(head -n 1 "$PAR/$i.corpo" | tr -d '\r'),$(cat "$PAR/$i.meta")"
done | tee -a "$TXT.tmp"
echo "T7 códigos HTTP: $(for f in "$PAR"/*.meta; do sed 's/.*,//' "$f"; echo; done | sort | uniq -c | tr '\n' ' ')" | tee -a "$TXT.tmp"
ERR=$(docker exec dvwa sh -c "tail -n +$((E0 + 1)) /var/log/apache2/error.log | grep lab-defesa")
echo "T7 erros PHP/MySQL no registo do Apache durante o teste: $(printf '%s' "$ERR" | grep -c .)" | tee -a "$TXT.tmp"
[ -n "$ERR" ] && echo "$ERR" | tail -n 8 | tee -a "$TXT.tmp"
rm -rf "$PAR"

{
  echo "== $(agora) | login-seguro.php ($(grep -oE 'Revisão [0-9.]+' defesa/login-seguro.php | tail -n 1), SHA-256 $(sha256sum defesa/login-seguro.php | cut -c1-16)) no Docker dvwa (MAX_FALHAS=5, BLOQUEIO_MIN=15)"
  column -s, -t "$CSV"
  cat "$TXT.tmp"
} > "$TXT"; rm -f "$TXT.tmp"
echo "[lab] Guardado em $CSV e $TXT"
