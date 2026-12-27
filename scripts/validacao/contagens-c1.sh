#!/usr/bin/env bash
# Reconciliação das contagens do C1 (Low): tentativas anunciadas pelo Hydra, pedidos
# enviados (na captura), pedidos registados pelo Apache e eventos atribuídos à janela.
#
# Faz UMA execução do C1 igual às repetições, com o tcpdump em br-lab, e conta:
#  - linhas [ATTEMPT] do Hydra (tentativas anunciadas);
#  - pedidos GET com password= na captura (pedidos enviados ao servidor) e os pedidos
#    sem password= (obtenção da página e do cookie);
#  - respostas HTTP na captura;
#  - linhas com password= que o Apache registou na janela da execução.
#
# Uso:  export PHPSESSID=<valor>; sudo PHPSESSID="$PHPSESSID" ./scripts/validacao/contagens-c1.sh
#       (o sudo-rs do Ubuntu recente não aceita sudo -E)
# Resultado: capturas/c1-contagens.pcap e resultados/validacao/contagens-c1.txt
set -uo pipefail
source "$(dirname "$0")/comum.sh"
: "${PHPSESSID:?Defina primeiro: export PHPSESSID=<valor>}"
P=capturas/c1-contagens.pcap
H="$VAL/contagens-c1-hydra.txt"
rm -f hydra.restore
tcpdump -i br-lab -n -U -s 0 -w "$P" 'tcp port 80' 2>/dev/null &
TCP=$!; sleep 2
L0=$(docker exec dvwa sh -c 'wc -l < /var/log/apache2/access.log')
INICIO=$(agora)
./scripts/dvwa-hydra.sh low > "$H" 2>&1
FIM=$(agora)
sleep 2; kill -INT "$TCP"; wait "$TCP" 2>/dev/null
sed -i 's/PHPSESSID=[^;: ]*/PHPSESSID=<anonimizado>/g' "$H"
docker exec dvwa sh -c "tail -n +$((L0 + 1)) /var/log/apache2/access.log" > "$VAL/contagens-c1-access.tmp"

# Com -A, o tcpdump escreve o pedido duas vezes: no resumo do pacote ("length N: HTTP: GET ...")
# e no conteúdo em ASCII. As linhas de resumo são excluídas para contar cada pedido uma só vez.
payload() { tcpdump -nn -A -r "$P" "$1" 2>/dev/null | grep -av ' length [0-9]*: HTTP' ; }
pedidos() { payload 'tcp dst port 80' | grep -aoE "GET /vulnerabilities/brute/[^ ]* HTTP" ; }
{
  echo "== Janela: $INICIO -> $FIM"
  echo "Tentativas anunciadas ([ATTEMPT]): $(grep -c '\[ATTEMPT\]' "$H")"
  echo "Resultado do Hydra: $(grep -E '^\[[0-9]+\]\[' "$H" | sed -E 's/password: .*/password: <omitida>/' | head -n 1)"
  echo "Pedidos enviados com password= (captura): $(pedidos | grep -c 'password=')"
  echo "Pedidos enviados sem password= (captura): $(pedidos | grep -vc 'password=')"
  echo "Respostas HTTP (captura): $(payload 'tcp src port 80' | grep -aoE 'HTTP/1\.[01] [0-9]{3}' | wc -l)"
  echo "Respostas por código: $(payload 'tcp src port 80' | grep -aoE 'HTTP/1\.[01] [0-9]{3}' | awk '{print $2}' | sort | uniq -c | tr '\n' ' ')"
  echo "Ligações TCP abertas (SYN): $(tcpdump -nn -r "$P" 'tcp dst port 80 and tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn' 2>/dev/null | wc -l)"
  echo "Pedidos registados pelo Apache com password=: $(grep -c 'password=' "$VAL/contagens-c1-access.tmp")"
  echo "Pedidos registados pelo Apache sem password=: $(grep '/vulnerabilities/brute/' "$VAL/contagens-c1-access.tmp" | grep -vc 'password=')"
  echo "Palavras-passe repetidas nos pedidos (captura): $(pedidos | grep -oE 'password=[^&]*' | sort | uniq -d | wc -l)"
} | tee "$VAL/contagens-c1.txt"
rm -f "$VAL/contagens-c1-access.tmp"
[ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER:" capturas "$VAL"
echo "[lab] A captura contém a palavra-passe e o PHPSESSID: não a publique sem a mascarar."
