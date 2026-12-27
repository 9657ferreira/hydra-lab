#!/usr/bin/env bash
# Verifica a integridade de uma captura e os endereços que contém.
#
# Uso:  ./scripts/validacao/validar-pcap.sh capturas/c1-low.pcap
#
# Verifica: (1) se o tcpdump lê o ficheiro até ao fim sem "truncated dump file";
# (2) o número de pacotes, a primeira e a última hora; (3) os pares origem/destino;
# (4) quantos pacotes estão fora de 172.30.0.0/24 (deve ser 0); (5) o SHA-256.
# Resultado em resultados/validacao/pcap-<nome>.txt
set -uo pipefail
export LC_ALL=C

F="${1:?Indique o ficheiro .pcap}"
[ -f "$F" ] || { echo "Ficheiro inexistente: $F" >&2; exit 1; }
mkdir -p resultados/validacao
OUT="resultados/validacao/pcap-$(basename "$F" .pcap).txt"

{
  echo "== Ficheiro: $F"
  echo "== Data da verificação: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "== SHA-256"; sha256sum "$F"
  echo "== Leitura completa (erros do tcpdump):"
  ERR=$(tcpdump -nn -r "$F" 2>&1 >/dev/null | grep -v '^reading from file' || true)
  if [ -n "$ERR" ]; then echo "$ERR"; echo "RESULTADO: ficheiro com erros"; else echo "RESULTADO: lido até ao fim, sem erros"; fi
  if command -v capinfos >/dev/null 2>&1; then
    echo "== capinfos"; capinfos "$F"
  fi
  echo "== Pacotes: $(tcpdump -nn -r "$F" 2>/dev/null | wc -l)"
  echo "== Primeiro pacote: $(tcpdump -nn -tttt -r "$F" 2>/dev/null | head -n 1 | cut -c1-26)"
  echo "== Último pacote:   $(tcpdump -nn -tttt -r "$F" 2>/dev/null | tail -n 1 | cut -c1-26)"
  echo "== Pacotes fora de 172.30.0.0/24: $(tcpdump -nn -r "$F" 'not (src net 172.30.0.0/24 and dst net 172.30.0.0/24)' 2>/dev/null | wc -l)"
  echo "== Pares origem > destino (IPv4, sem portas), por número de pacotes:"
  tcpdump -nn -r "$F" ip 2>/dev/null | awk '{s=$3; d=$5; sub(/\.[0-9]+$/,"",s); sub(/\.[0-9]+:?$/,"",d); sub(/:$/,"",d); print s" > "d}' \
    | sort | uniq -c | sort -rn | head -n 10
  echo "== Protocolos não IPv4 (ARP, IPv6):"
  tcpdump -nn -r "$F" 'not ip' 2>/dev/null | awk '{print $2}' | sort | uniq -c
} | tee "$OUT"
echo "[lab] Guardado em $OUT"
