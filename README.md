# Laboratório de brute force com o Hydra

Trabalho Prático 1 de Segurança de Software (Modalidade A: exploração de uma ferramenta existente).
Autor: António Ferreira, n.º 35606.

Este repositório contém tudo o que é preciso para repetir os quatro cenários do relatório
num laboratório isolado: os alvos em Docker, as listas de palavras-passe, os scripts dos
ataques, as regras de deteção e as capturas de tráfego.

> **Aviso legal.** Os alvos são contentores locais, vulneráveis de propósito. Usar o Hydra
> contra sistemas de terceiros sem autorização é crime (Lei n.º 109/2009, Lei do Cibercrime).
> Não exponhas estes contentores fora da tua máquina.

## Conteúdo

| Caminho | Conteúdo |
|---|---|
| `docker-compose.yml` | Alvos: DVWA (porta 80) e SSH vulnerável (porta 2222), na rede `br-lab` |
| `ssh/` | Imagem do alvo SSH: contas de teste, sshd e fail2ban opcional |
| `wordlists/` | `passwords.txt` (150, `password` na posição 75), `curta.txt` (18, posição 10), `users.txt`, `spray.txt` |
| `scripts/` | Ataques (`dvwa-hydra.sh`, `ssh-spray.sh`), captura (`captura.sh`), Suricata (`suricata.sh`) e registos (`logs.sh`) |
| `defesa/` | Regras Suricata, correção proposta do formulário (`login-seguro.php`) e limitação de pedidos (`nginx-rate-limit.conf`) |
| `capturas/` | Ficheiros `.pcap` de cada cenário, só com tráfego do laboratório |

## Requisitos

Testado numa VM Ubuntu Desktop 26.04 (VirtualBox, rede NAT só para instalar pacotes).

```bash
sudo apt update
sudo apt install -y docker.io docker-compose-v2 hydra tcpdump suricata
sudo usermod -aG docker $USER
sudo reboot
```

Depois de reiniciar, confirma com `docker run --rm hello-world`.

## Arranque do laboratório

```bash
cd hydra-lab
chmod +x scripts/*.sh
docker compose up -d --build
docker compose ps
```

- **Porta 80 ocupada?** Vê o que a usa com `sudo ss -ltnp | grep ':80 '`. Se for o nginx, pára-o com `sudo systemctl stop nginx`.
- **Já tens um contentor `dvwa` antigo?** Apaga-o antes com `docker rm -f dvwa`.

Primeira utilização da DVWA:
1. Abre http://localhost/setup.php e clica em **Create / Reset Database**.
2. Entra com `admin` / `password`.
3. Copia o cookie `PHPSESSID`. No Firefox: **Shift+F9**, **Cookies**, `http://localhost`.
4. Guarda-o numa variável no terminal: `export PHPSESSID=<valor>`.

## Cenários

Todos os comandos correm a partir da raiz do repositório.

| # | Cenário | Comando |
|---|---|---|
| C1 | DVWA Low: sem proteção | `./scripts/dvwa-hydra.sh low` |
| C2 | DVWA Medium: atraso de 2 s por falha | `./scripts/dvwa-hydra.sh medium` |
| C3 | DVWA High: token anti-CSRF | `./scripts/dvwa-hydra.sh high` |
| C4a | SSH: password spraying sem defesa | `./scripts/ssh-spray.sh` |
| C4b | SSH: password spraying com fail2ban | `FAIL2BAN=1 docker compose up -d --force-recreate ssh` e depois `./scripts/ssh-spray.sh` |

Para a lista curta (vídeo), junta o caminho da lista ao comando, por exemplo `./scripts/dvwa-hydra.sh medium wordlists/curta.txt`.

Resultados esperados:
- **C1:** `password` em poucos segundos.
- **C2:** `password`, mas cerca de 35 vezes mais devagar.
- **C3:** falso positivo (uma palavra-passe errada dada como válida).
- **C4a:** `carla` / `Mudar123`.
- **C4b:** o endereço de origem é bloqueado após 5 falhas, e o Hydra deixa de conseguir ligar antes de chegar à `carla`.

Para repor o fail2ban sem bloqueios: `docker compose up -d --force-recreate ssh` (fica com `FAIL2BAN=0`).

## Perspetiva defensiva

Em três terminais, durante um ataque:

```bash
sudo ./scripts/captura.sh c1-low          # grava capturas/c1-low.pcap
sudo ./scripts/suricata.sh                # Suricata com defesa/suricata/hydra.rules
tail -f /tmp/suricata-lab/fast.log        # alertas
```

Depois do ataque:

```bash
./scripts/logs.sh dvwa     # pedidos no access.log do Apache
./scripts/logs.sh ssh      # falhas no auth.log
./scripts/logs.sh f2b      # IPs bloqueados pelo fail2ban
```

## Limpeza

```bash
docker compose down        # pára e remove os contentores e a rede
```
