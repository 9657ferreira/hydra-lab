#!/usr/bin/env bash
# Relaciona o SID 9000003 (contagem de SYN para a porta 22) com as ligações e as tentativas
# de autenticação no C4b (spraying SSH com o fail2ban ativo).
#
# Faz UMA execução do C4b igual às repetições (mesmo script e listas), com o tcpdump em br-lab,
# e conta: SYN iniciais, retransmissões de SYN, ligações estabelecidas (SYN-ACK),
# recusas (RST e ICMP port-unreachable do iptables REJECT) e tentativas no auth.log.
# Se o Suricata estiver a correr (sudo ./scripts/suricata.sh), conta também os alertas 9000003.
#
# Uso:  sudo ./scripts/validacao/c4b-syn.sh
# Resultado: capturas/c4b-syn.pcap e resultados/validacao/c4b-syn.txt
set -uo pipefail
source "$(dirname "$0")/comum.sh"
P=capturas/c4b-syn.pcap
FAST=/tmp/suricata-lab/fast.log
ANTES=$( [ -f "$FAST" ] && grep -c ':9000003:' "$FAST" || echo 0 )

FAIL2BAN=1 docker compose up -d --force-recreate ssh > /dev/null 2>&1; sleep 8
rm -f hydra.restore
tcpdump -i br-lab -n -U -w "$P" 'tcp port 22 or icmp' 2>/dev/null &
TCP=$!; sleep 2
INICIO=$(agora)
./scripts/ssh-spray.sh > "$VAL/c4b-syn-hydra.txt" 2>&1
FIM=$(agora)
sleep 2; kill -INT "$TCP"; wait "$TCP" 2>/dev/null
docker exec ssh-alvo cat /var/log/auth.log > "$VAL/c4b-syn-auth.log" 2>/dev/null || true
docker exec ssh-alvo fail2ban-client status sshd > "$VAL/c4b-syn-f2b.txt" 2>&1 || true
DEPOIS=$( [ -f "$FAST" ] && grep -c ':9000003:' "$FAST" || echo 0 )

conta() { tcpdump -nn -r "$P" "$1" 2>/dev/null | wc -l; }
{
  echo "== Janela: $INICIO -> $FIM"
  echo "Tentativas anunciadas pelo Hydra ([ATTEMPT]): $(grep -c '\[ATTEMPT\]' "$VAL/c4b-syn-hydra.txt")"
  echo "SYN para a porta 22 (todos, inclui retransmissões): $(conta 'tcp dst port 22 and tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn')"
  echo "Ligações distintas (porta de origem diferente): $(tcpdump -nn -r "$P" 'tcp dst port 22 and tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn' 2>/dev/null | awk '{print $3}' | sort -u | wc -l)"
  echo "SYN-ACK do servidor (ligações aceites): $(conta 'tcp src port 22 and tcp[tcpflags] & (tcp-syn|tcp-ack) == (tcp-syn|tcp-ack)')"
  echo "RST do servidor: $(conta 'tcp src port 22 and tcp[tcpflags] & tcp-rst != 0')"
  echo "ICMP port-unreachable (REJECT do fail2ban): $(conta 'icmp[icmptype] == icmp-unreach')"
  echo "auth.log: Failed password: $(grep -c 'Failed password' "$VAL/c4b-syn-auth.log")  Accepted: $(grep -c 'Accepted' "$VAL/c4b-syn-auth.log")"
  echo "Alertas 9000003 nesta execução: $((DEPOIS - ANTES)) (0 se o Suricata não estava a correr)"
  echo "== Estado do fail2ban"; cat "$VAL/c4b-syn-f2b.txt"
  echo "== SYN por segundo (mostra as rajadas de reconexão)"
  tcpdump -nn -tttt -r "$P" 'tcp dst port 22 and tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn' 2>/dev/null \
    | cut -c12-19 | uniq -c | head -n 40
} | tee "$VAL/c4b-syn.txt"
docker compose up -d --force-recreate ssh > /dev/null 2>&1
[ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER:" capturas "$VAL"
echo "[lab] SSH reposto sem fail2ban. Valide a captura: ./scripts/validacao/validar-pcap.sh $P"
