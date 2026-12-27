#!/usr/bin/env bash
# Verifica o isolamento do laboratório e regista as evidências num ficheiro de texto.
#
# Uso (na raiz do repositório, com os Dockers em execução):
#   sudo ./scripts/validacao/isolamento.sh
# Resultado: resultados/validacao/isolamento.txt e capturas/isolamento-nat.pcap
#
# O que verifica:
#  1. portas publicadas pelo Docker e sockets em escuta (só 127.0.0.1);
#  2. o MESMO pedido HTTP (/vulnerabilities/brute/) a 127.0.0.1 e ao endereço NAT da VM,
#     com o código de saída e a mensagem de erro do curl (o "000" do curl não é um código HTTP:
#     significa que não houve resposta HTTP);
#  3. o mesmo para o SSH (porta 2222);
#  4. os pacotes desses pedidos (captura curta em lo: SYN e RST mostram a recusa da ligação);
#  5. a rede dos Dockers (sub-rede, gateway, ligação a outras redes).
# A ausência de reencaminhamento de portas no VirtualBox verifica-se no Windows (ver PASSOS-VALIDACAO.md).
set -uo pipefail
source "$(dirname "$0")/comum.sh"
OUT="$VAL/isolamento.txt"
NAT_IF="${NAT_IF:-$(ip -o -4 route show default | awk '{print $5}' | head -n 1)}"
NAT_IP=$(ip -o -4 addr show dev "$NAT_IF" | awk '{print $4}' | cut -d/ -f1 | head -n 1)
CAMINHO=/vulnerabilities/brute/

pedido() {   # pedido <url>: mostra código HTTP, código de saída e erro do curl
  local url="$1" codigo saida erro
  erro=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 "$url" 2>&1 >/dev/null); saida=$?
  codigo=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$url")
  echo "  $url -> código HTTP: $codigo | saída do curl: $saida | erro: ${erro:-nenhum}"
}

{
  echo "== Data: $(agora)"
  echo "== Interface NAT: $NAT_IF ($NAT_IP)"
  echo "== 1. Portas publicadas pelo Docker"
  docker ps --format '{{.Names}}: {{.Ports}}'
  echo "== Sockets TCP em escuta (ss -ltnp)"
  ss -ltnp | awk 'NR==1 || /:80 |:2222 |:8080 /'
  echo "== 2. Pedido HTTP ao mesmo caminho ($CAMINHO)"
  timeout -s INT 12 tcpdump -i lo -n -U -w capturas/isolamento-nat.pcap "host $NAT_IP and (port 80 or port 2222)" 2>/dev/null &
  TCP=$!; sleep 2
  pedido "http://127.0.0.1$CAMINHO"
  pedido "http://$NAT_IP$CAMINHO"
  echo "  (sem sessão, a DVWA responde 302 para login.php; o que importa é haver ou não resposta HTTP)"
  echo "== 3. SSH (porta 2222)"
  for h in 127.0.0.1 "$NAT_IP"; do
    r=$(timeout 5 bash -c "exec 3<>/dev/tcp/$h/2222 && head -c 40 <&3" 2>&1 | tr -d '\r\n'); s=$?
    echo "  $h:2222 -> saída: $s | resposta: ${r:-nenhuma}"
  done
  wait "$TCP" 2>/dev/null
  echo "== 4. Pacotes trocados com $NAT_IP durante os pedidos (interface lo)"
  tcpdump -nn -r capturas/isolamento-nat.pcap 2>/dev/null | head -n 20
  echo "  (a VM entrega a si própria os pedidos ao seu endereço pela interface lo; SYN seguido de RST = porta sem serviço)"
  echo "== Regras de encaminhamento do Docker (DNAT) para as portas publicadas"
  iptables -t nat -S DOCKER 2>/dev/null | grep -E 'dport (80|2222)' || nft list ruleset 2>/dev/null | grep -E 'dport (80|2222)'
  echo "== 5. Rede do laboratório"
  docker network inspect hydra-lab_lab --format 'sub-rede={{range .IPAM.Config}}{{.Subnet}} gateway={{.Gateway}}{{end}} interna={{.Internal}}'
  docker network inspect hydra-lab_lab --format '{{range .Containers}}{{.Name}} {{.IPv4Address}}{{"\n"}}{{end}}'
  for c in dvwa ssh-alvo; do
    echo "  $c ligado às redes: $(docker inspect "$c" --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}')"
  done
  echo "== Rota por omissão da VM"; ip route show default
} 2>&1 | tee "$OUT"
echo "[lab] Guardado em $OUT"
