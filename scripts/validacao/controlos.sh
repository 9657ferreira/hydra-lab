#!/usr/bin/env bash
# Controlos negativos: atividade legítima, sem ferramentas de ataque, em janelas rotuladas.
# Serve para medir falsos positivos do Suricata, do fail2ban e do Hydra Lab Report.
#
#  legit-dvwa  - utilização normal da DVWA: login, navegação por várias páginas com pausas,
#                um engano na palavra-passe do formulário e depois a palavra-passe certa;
#  legit-ssh   - SSH legítimo à conta carla com o fail2ban ATIVO: um engano seguido da
#                palavra-passe certa, e mais duas ligações corretas espaçadas.
#
# Antes de correr: Suricata ativo noutro terminal (sudo ./scripts/suricata.sh).
# Uso:  ./scripts/validacao/controlos.sh
#   variáveis opcionais: SSH_USER (carla) e SSH_PASS (palavra-passe da conta de teste)
# Resultado: resultados/controlos/janelas.csv (microssegundos), legit-ssh-auth.log,
#            legit-ssh-fail2ban.log e resultados/validacao/controlos.txt
set -uo pipefail
source "$(dirname "$0")/comum.sh"
DIR=resultados/controlos
mkdir -p "$DIR"
J="$DIR/janelas.csv"
[ -f "$J" ] || echo "ensaio,execucao,inicio,fim" > "$J"
SSH_USER="${SSH_USER:-carla}"
: "${SSH_PASS:?Defina SSH_PASS com a palavra-passe da conta de teste $SSH_USER}"
FAST=/tmp/suricata-lab/fast.log
n_alertas() { [ -f "$FAST" ] && wc -l < "$FAST" || echo 0; }

# ---------------------------------------------------------------- legit-dvwa
A0=$(n_alertas)
INICIO=$(agora)
SID=$(login_dvwa) || exit 1
C="PHPSESSID=$SID; security=low"
for p in index.php instructions.php vulnerabilities/brute/ about.php vulnerabilities/brute/; do
  curl -s -o /dev/null -w "  $p %{http_code}\n" -b "$C" "$DVWA_URL/$p"; sleep 6
done
curl -s -o /dev/null -w "  engano %{http_code}\n" -b "$C" \
  "$DVWA_URL/vulnerabilities/brute/?username=$DVWA_USER&password=engano-legitimo&Login=Login"; sleep 8
curl -s -b "$C" "$DVWA_URL/vulnerabilities/brute/?username=$DVWA_USER&password=$DVWA_PASS&Login=Login" \
  | grep -q "Welcome to the password protected area" && echo "  palavra-passe certa: aceite" || echo "  palavra-passe certa: NÃO aceite"
FIM=$(agora)
echo "legit-dvwa,1,$INICIO,$FIM" >> "$J"
A1=$(n_alertas)

# ---------------------------------------------------------------- legit-ssh (fail2ban ativo)
FAIL2BAN=1 docker compose up -d --force-recreate ssh > /dev/null 2>&1; sleep 8
ASK=$(mktemp); chmod 700 "$ASK"
ligar() {   # ligar <palavra-passe>: uma ligação SSH não interativa
  printf '#!/bin/sh\necho "%s"\n' "$1" > "$ASK"
  SSH_ASKPASS="$ASK" SSH_ASKPASS_REQUIRE=force DISPLAY=:0 setsid -w ssh -p 2222 \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no \
    -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 -o LogLevel=ERROR \
    "$SSH_USER@127.0.0.1" true < /dev/null && echo "  ssh: aceite" || echo "  ssh: recusado"
}
INICIO=$(agora)
ligar "engano-legitimo"; sleep 4
ligar "$SSH_PASS"; sleep 20
ligar "$SSH_PASS"; sleep 20
ligar "$SSH_PASS"
FIM=$(agora)
rm -f "$ASK"
echo "legit-ssh,1,$INICIO,$FIM" >> "$J"
docker exec ssh-alvo cat /var/log/auth.log > "$DIR/legit-ssh-1-auth.log" 2>/dev/null || true
docker exec ssh-alvo sh -c 'cat /var/log/fail2ban.log 2>/dev/null' > "$DIR/legit-ssh-1-fail2ban.log" || true
F2B=$(docker exec ssh-alvo fail2ban-client status sshd 2>&1)
A2=$(n_alertas)
docker compose up -d --force-recreate ssh > /dev/null 2>&1

{
  echo "== $(agora) | controlos negativos"
  echo "Alertas Suricata durante legit-dvwa: $((A1 - A0))"
  echo "Alertas Suricata durante legit-ssh: $((A2 - A1))"
  [ -f "$FAST" ] || echo "AVISO: $FAST não existe (o Suricata não estava a correr)"
  echo "Estado do fail2ban no fim de legit-ssh:"; echo "$F2B"
  echo "auth.log: Failed password: $(grep -c 'Failed password' "$DIR/legit-ssh-1-auth.log")  Accepted: $(grep -c 'Accepted' "$DIR/legit-ssh-1-auth.log")"
  echo "Janelas:"; cat "$J"
} | tee "$VAL/controlos.txt"
echo "[lab] SSH reposto sem fail2ban."
