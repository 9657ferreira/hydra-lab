#!/usr/bin/env bash
# Grava o tráfego da rede do laboratório (bridge br-lab) num ficheiro .pcap.
# Só contém tráfego gerado no laboratório (contentores locais).
#
# Uso:  sudo ./scripts/captura.sh c1-low      (Ctrl+C para parar)
#   ficheiro: capturas/c1-low.pcap
set -euo pipefail

NOME="${1:?Indique o nome da captura, por exemplo c1-low}"
mkdir -p capturas
echo "[lab] A capturar em br-lab para capturas/${NOME}.pcap (Ctrl+C para parar)"
tcpdump -i br-lab -n -w "capturas/${NOME}.pcap"
