#!/usr/bin/env bash
# Regista a versão e a origem exata da DVWA executada no laboratório e confirma que o código
# analisado no relatório (low.php, medium.php, high.php) é o código que correu.
#
# Uso:  ./scripts/validacao/dvwa-versao.sh
# Resultado: resultados/validacao/dvwa-versao.txt e cópias dos três ficheiros em
#            resultados/validacao/dvwa-fonte/ (para citar no relatório)
#
# Compara o SHA-256 dos ficheiros dentro do Docker com o do repositório da imagem
# (github.com/opsxcq/docker-vulnerable-dvwa, ramo master). Se não houver internet, a
# comparação é omitida e ficam só os valores locais.
set -uo pipefail
source "$(dirname "$0")/comum.sh"
OUT="$VAL/dvwa-versao.txt"
SRC=/var/www/html/vulnerabilities/brute/source
RAW=https://raw.githubusercontent.com/opsxcq/docker-vulnerable-dvwa/master/dvwa/vulnerabilities/brute/source
mkdir -p "$VAL/dvwa-fonte"
{
  echo "== $(agora)"
  echo "== Imagem"
  docker image inspect vulnerables/web-dvwa --format 'Id: {{.Id}}
RepoDigests: {{range .RepoDigests}}{{.}} {{end}}
Criada: {{.Created}}'
  echo "Docker em execução usa a imagem: $(docker inspect dvwa --format '{{.Image}}')"
  echo "== Versão declarada pela aplicação"
  docker exec dvwa grep -A2 -E 'function dvwa(VersionGet|ReleaseDateGet)' /var/www/html/dvwa/includes/dvwaPage.inc.php
  echo "== Primeira linha do CHANGELOG"
  docker exec dvwa sh -c 'head -n 3 /var/www/html/CHANGELOG.md 2>/dev/null || ls /var/www/html'
  echo "== Código do formulário (SHA-256 no Docker | no repositório da imagem)"
  for n in low medium high; do
    docker cp "dvwa:$SRC/$n.php" "$VAL/dvwa-fonte/$n.php" > /dev/null
    l=$(sha256sum "$VAL/dvwa-fonte/$n.php" | cut -d' ' -f1)
    r=$(curl -fsSL --max-time 15 "$RAW/$n.php" 2>/dev/null | sha256sum | cut -d' ' -f1)
    [ "$r" = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" ] && r="(sem acesso)"
    echo "  $n.php  $l | $r  $( [ "$l" = "$r" ] && echo IGUAL || echo '' )"
  done
  echo "== Linhas relevantes"
  grep -n -E 'sleep|checkToken|generateSessionToken|\$_GET|\$_REQUEST' "$VAL/dvwa-fonte/"*.php
} 2>&1 | tee "$OUT"
