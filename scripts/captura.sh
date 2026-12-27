#!/usr/bin/env bash
# Grava o tráfego da rede do laboratório (bridge br-lab) num ficheiro .pcap.
# Só contém tráfego gerado no laboratório (Dockers locais).
#
# Uso:  sudo ./scripts/captura.sh c1-low          (Ctrl+C para parar)
#       sudo ./scripts/captura.sh c1-low 30       (para sozinho ao fim de 30 s)
#   ficheiro: capturas/c1-low.pcap
#
# -U escreve cada pacote no ficheiro assim que é capturado, e o tcpdump só é
# parado com SIGINT (Ctrl+C ou timeout -s INT), o que fecha o ficheiro de forma
# correta. Não copie nem analise o ficheiro enquanto a captura decorre, e nunca
# pare o tcpdump com kill -9: é assim que surge "truncated dump file".
# Valide o ficheiro com:  ./scripts/validacao/validar-pcap.sh capturas/c1-low.pcap
set -uo pipefail

NOME="${1:?Indique o nome da captura, por exemplo c1-low}"
DUR="${2:-}"
mkdir -p capturas
F="capturas/${NOME}.pcap"
echo "[lab] A capturar em br-lab para ${F} (Ctrl+C para parar)"
trap ':' INT         # o Ctrl+C chega ao tcpdump; o script continua para fechar o ficheiro
if [ -n "$DUR" ]; then
  timeout -s INT "$DUR" tcpdump -i br-lab -n -U -w "$F"
else
  tcpdump -i br-lab -n -U -w "$F"
fi
trap - INT
sync
# o ficheiro foi criado como root (sudo): devolve-o ao utilizador para os passos seguintes
[ -n "${SUDO_USER:-}" ] && chown "$SUDO_USER:" capturas "$F"
chmod 644 "$F"
echo "[lab] Captura fechada: ${F} ($(stat -c %s "$F") bytes)"
