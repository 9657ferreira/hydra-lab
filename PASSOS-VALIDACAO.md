# Validações a executar na máquina virtual

Lista das validações experimentais que faltam para fechar as correções do relatório. Todos os
testes decorrem na VM Ubuntu do laboratório, contra os Dockers locais (127.0.0.1 e a rede
`br-lab`, 172.30.0.0/24). Nenhum script envia pedidos para fora da VM; só o passo 9 descarrega a
imagem oficial `nginx:alpine` do Docker Hub, se ainda não existir.

Os resultados ficam em `resultados/validacao/` e `resultados/controlos/`. Depois de cada passo,
envie o ficheiro `.txt` indicado (ou uma captura de ecrã do terminal). **Nada é escrito no
relatório antes de chegarem estes resultados.**

Já recolhido no Windows (anfitrião): `resultados/validacao/virtualbox-vm.txt`. A VM
`Ubuntu_Software_Seguro` tem uma só placa de rede, em NAT, e nenhuma regra de reencaminhamento de
portas (`VBoxManage showvminfo`, 26/12/2026).

## 0. Preparação

```bash
# copiar da pasta partilhada para ~/hydra-lab, sem tocar nas capturas e resultados já feitos na VM
rsync -av --exclude guiao-video.pdf --exclude capturas/ --exclude resultados/ --exclude dados/ /media/sf_scripts/hydra-lab/ ~/hydra-lab/
cd ~/hydra-lab
chmod +x scripts/*.sh scripts/validacao/*.sh hydra-lab-report/*.sh
docker compose up -d
```

## 1. Testes automáticos do Hydra Lab Report 1.1

```bash
cd ~/hydra-lab/hydra-lab-report && python3 -m unittest -v; cd ..
```
Esperado: `Ran 33 tests ... OK`. **Enviar:** captura de ecrã das últimas linhas.

## 2. Isolamento (item 2 do enunciado das correções)

```bash
sudo ./scripts/validacao/isolamento.sh
```
Mostra as portas publicadas (só `127.0.0.1`), o mesmo pedido `/vulnerabilities/brute/` a
`127.0.0.1` e ao endereço NAT da VM, com o código de saída do curl (o `000` não é um código HTTP;
a causa esperada é `Connection refused`, saída 7, mas é o resultado que o decide), os pacotes SYN/RST
desse pedido, as regras DNAT do Docker e as redes a que cada Docker está ligado.
**Enviar:** `resultados/validacao/isolamento.txt` e uma captura de ecrã do terminal (nova figura).

## 3. Versão da DVWA e código analisado

```bash
./scripts/validacao/dvwa-versao.sh
```
Regista o `Id` e o `RepoDigest` completos da imagem, a versão que a aplicação declara e o SHA-256
de `low.php`, `medium.php` e `high.php` dentro do Docker, comparado com o repositório da imagem.
**Enviar:** `resultados/validacao/dvwa-versao.txt`.

## 4. Nova captura válida do C1 (substitui a Figura 20)

Terminal 1:
```bash
sudo ./scripts/captura.sh c1-low
```
Terminal 2 (com o `PHPSESSID` de uma sessão iniciada no Firefox):
```bash
export PHPSESSID=<valor>; ./scripts/dvwa-hydra.sh low
```
Quando o Hydra terminar, esperar 2 s e carregar **uma vez** em Ctrl+C no terminal 1, e esperar
pela linha `[lab] Captura fechada: ... bytes` (a data do primeiro pacote no validador tem de ser a
de hoje; se for antiga, a captura não foi refeita). Depois:
```bash
./scripts/validacao/validar-pcap.sh capturas/c1-low.pcap
python3 scripts/validacao/mascarar-pcap.py capturas/c1-low.pcap
./scripts/validacao/validar-pcap.sh capturas/c1-low.pcap
tcpdump -nn -r capturas/c1-low.pcap 'tcp port 80' | head -n 15
```
O validador deve indicar `lido até ao fim, sem erros` e `Pacotes fora de 172.30.0.0/24: 0`.
**Enviar:** `resultados/validacao/pcap-c1-low.txt` e uma captura de ecrã do último comando
(nova figura, sem a mensagem `truncated dump file`).

## 5. Reconciliação das contagens do C1

```bash
export PHPSESSID=<valor>; sudo PHPSESSID="$PHPSESSID" ./scripts/validacao/contagens-c1.sh
```
Conta, numa execução, as tentativas anunciadas (`[ATTEMPT]`), os pedidos enviados (captura), as
respostas e os pedidos registados pelo Apache. **Enviar:** `resultados/validacao/contagens-c1.txt`.
Se possível, repetir 2 vezes (as contagens anteriores variaram entre execuções).

## 6. Bloqueio da sessão PHP (5 repetições por condição)

```bash
./scripts/validacao/bloqueio-sessao.sh 5
```
**Enviar:** `resultados/validacao/bloqueio-sessao.txt` (média, mediana, desvio-padrão amostral,
mínimo e máximo) e `bloqueio-sessao.csv`.

## 7. SID 9000003 e ligações SSH no C4b

Terminal 1: `sudo ./scripts/suricata.sh`. Terminal 2:
```bash
sudo ./scripts/validacao/c4b-syn.sh
./scripts/validacao/validar-pcap.sh capturas/c4b-syn.pcap
```
Conta SYN (com retransmissões), ligações distintas, SYN-ACK, RST, ICMP de recusa, tentativas no
`auth.log` e alertas 9000003. **Enviar:** `resultados/validacao/c4b-syn.txt`.

## 8. Mitigação na aplicação: `defesa/login-seguro.php` (revisão 1.1)

```bash
./scripts/validacao/mitigacao-login.sh
```
Instala uma página de teste temporária no Docker dvwa (removida no fim), com contas de teste
próprias, e testa: login legítimo, atrasos de ~1, 2, 4, 8, 8 s, bloqueio, outra conta não
afetada, conta inexistente com o mesmo atraso, fim do bloqueio (tempo simulado) e oito pedidos em
paralelo. **Enviar:** `resultados/validacao/mitigacao-login.txt`. Se aparecer um erro de PDO ou
de configuração, enviar a mensagem completa.

## 9. Limitação de pedidos no nginx: `defesa/nginx-rate-limit.conf`

```bash
./scripts/validacao/nginx-rate-limit.sh
```
Demora cerca de 3 minutos. Esperado (a confirmar): em 10 pedidos rápidos, 4 aceites e 6 com 429; os
pedidos legítimos espaçados 13 s e as outras páginas não são limitados.
**Enviar:** `resultados/validacao/nginx-rate-limit.txt`.

## 10. Controlos negativos (atividade legítima)

Terminal 1: `sudo ./scripts/suricata.sh` (se não estiver a correr). Terminal 2:
```bash
SSH_PASS=<palavra-passe da conta de teste carla> ./scripts/validacao/controlos.sh
```
Uso normal da DVWA (com um engano) e SSH legítimo com o fail2ban ativo (um engano e três ligações
corretas). Esperado (a confirmar): 0 alertas Suricata, nenhum bloqueio do fail2ban.
**Enviar:** `resultados/validacao/controlos.txt`.

## 11. Hydra Lab Report com os dados reais e os controlos

```bash
cd ~/hydra-lab/hydra-lab-report
bash recolher-registos.sh
python3 janelas.py ../resultados/repeticoes/janelas.csv ../resultados/controlos/janelas.csv cenarios-lab.json
ARGS=""
for f in ../resultados/repeticoes/c4*-auth.log ../resultados/controlos/*-auth.log; do [ -f "$f" ] && ARGS="$ARGS --auth $f"; done
for f in ../resultados/repeticoes/c4*-fail2ban.log ../resultados/controlos/*-fail2ban.log; do [ -s "$f" ] && ARGS="$ARGS --fail2ban $f"; done
# alertas guardados das repetições (o /tmp/suricata-lab apaga-se ao reiniciar a VM) e dos controlos
for f in ../resultados/repeticoes/fast-*.log dados/fast.log; do [ -f "$f" ] && ARGS="$ARGS --suricata-fast $f"; done
python3 -m hlr --apache dados/access.log $ARGS --scenarios cenarios-lab.json -o saida-lab
cat saida-lab/metricas.csv saida-lab/avaliacao.csv
cp -r saida-lab "<pasta partilhada>/resultados-vm/saida-lab-v11"
firefox saida-lab/relatorio.html
```
**Enviar:** captura de ecrã do terminal (resumo e métricas), `metricas.csv`, `avaliacao.csv` e uma
captura de ecrã legível do `relatorio.html` no Firefox (figura do relatório).

## 12. Reprodutibilidade do repositório

```bash
rm -rf /tmp/hl-teste && git clone ~/hydra-lab /tmp/hl-teste && cd /tmp/hl-teste
docker compose config --quiet && echo "compose válido"
cd hydra-lab-report && python3 -m unittest 2>&1 | tail -n 3
grep -rIl -E 'PHPSESSID=[a-wyz0-9]{10,}' /tmp/hl-teste --exclude-dir=.git || echo "sem PHPSESSID por mascarar"
```
**Enviar:** captura de ecrã. Os commits e o `git push` ficam a seu cargo, depois de rever as alterações.

## Não fazer

- Não publicar `capturas/c1-contagens.pcap`, `capturas/c4b-syn.pcap` nem `dados/` sem os mascarar.
- Não correr nenhum destes scripts contra endereços fora do laboratório.
