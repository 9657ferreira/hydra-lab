# Análise de Ataques à Autenticação com o THC Hydra: Deteção e Mitigação em Ambiente Laboratorial

Trabalho Prático 1 de Segurança de Software (Modalidade A: exploração de uma ferramenta existente).
Autor: António Ferreira, n.º 35606. Docentes: Pedro Carneiro e Manuel Carvalho.

Este repositório contém o necessário para repetir os cinco ensaios do relatório num laboratório
isolado: os alvos em Dockers locais, as listas de palavras-passe, os scripts dos ensaios, as
regras de deteção, as capturas de tráfego, os resultados e a ferramenta de análise defensiva
**Hydra Lab Report**.

> **Aviso legal.** Os alvos são contentores Docker locais, vulneráveis de propósito. Usar o Hydra
> contra sistemas de terceiros sem autorização é crime (Lei n.º 109/2009, Lei do Cibercrime).
> Não exponhas estes contentores fora da VM.

## Conteúdo

| Caminho | Conteúdo |
|---|---|
| `docker-compose.yml` | Alvos: DVWA (`127.0.0.1:80`) e SSH (`127.0.0.1:2222`), na rede `br-lab` (172.30.0.0/24) |
| `ssh/` | Imagem do alvo SSH: contas de teste, sshd e fail2ban opcional |
| `wordlists/` | `passwords.txt` (150, `password` na posição 75), `curta.txt` (18, posição 10), `users.txt`, `spray.txt` |
| `scripts/` | Ensaios (`dvwa-hydra.sh`, `ssh-spray.sh`), repetições (`repeticoes.sh`), captura (`captura.sh`), Suricata (`suricata.sh`) e registos (`logs.sh`) |
| `scripts/validacao/` | Validações experimentais (isolamento, integridade dos `.pcap`, contagens, bloqueio da sessão PHP, SYN no C4b, mitigações, controlos negativos, versão da DVWA) |
| `PASSOS-VALIDACAO.md` | Ordem de execução das validações e resultados a recolher |
| `defesa/` | Regras Suricata, correção do formulário (`login-seguro.php`, revisão 1.2), página de teste (`teste/teste-login.php`) e limitação de pedidos (`nginx-rate-limit.conf`) |
| `capturas/` | Ficheiros `.pcap`, só com tráfego do laboratório |
| `resultados/resultados.csv` | Resultados da primeira execução de cada ensaio (tempo, tentativas, evidência) |
| `resultados/repeticoes/` | Cinco repetições de cada cenário: saída do Hydra (sessão anonimizada), `tempos.csv`, `janelas.csv`, `auth.log`, `fail2ban.log` e `fast.log` |
| `resultados/resumo-repeticoes.csv` | Média, desvio-padrão amostral, mediana, mínimo e máximo de cada cenário |
| `resultados/validacao/` | Resultados das validações de 27/12/2026 (isolamento, versão da DVWA, capturas, contagens, sessão PHP, SYN no C4b, mitigações; `virtualbox-vm.txt`: placa NAT sem reencaminhamento) |
| `resultados/controlos/` | Controlos negativos (utilização legítima da DVWA e do SSH): janelas e registos |
| `resultados/hlr-1.1/` | Saída do Hydra Lab Report 1.1 sobre os registos reais e os controlos, com as métricas |
| `hydra-lab-report/` | Ferramenta de análise defensiva dos registos (ver o README próprio) |

## Versões

| Componente | Versão |
|---|---|
| SO da VM | Ubuntu Desktop 26.04, 4 vCPU, 8 GB RAM, disco de 25 GB (Oracle VirtualBox 7.2.20, NAT sem reencaminhamento; anfitrião Windows 11 Pro, i7-14650HX, 32 GB) |
| THC Hydra | 9.6 |
| Suricata | 8.0.3 |
| DVWA | «1.10 *Development*» (2015-10-08), a cópia incluída em [opsxcq/docker-vulnerable-dvwa](https://github.com/opsxcq/docker-vulnerable-dvwa); imagem `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` (etiqueta `latest`) |
| Python (ferramenta) | 3.14.4 na VM (requer 3.8 ou superior, só biblioteca padrão) |
| Docker Engine / Compose | 29.1.3 / 2.40.3 |
| OpenSSH do alvo / fail2ban | 9.6p1 (Ubuntu 3ubuntu13.20) / 1.0.2 |
| tcpdump / Firefox | 4.99.6 (libpcap 1.10.6) / 154.0 |

## Instalação

```bash
sudo apt update
sudo apt install -y docker.io docker-compose-v2 hydra tcpdump suricata python3
sudo usermod -aG docker $USER
sudo reboot
```

Depois de reiniciar, confirma com `docker run --rm hello-world`.

## Arranque e validação do laboratório

```bash
cd hydra-lab
chmod +x scripts/*.sh scripts/validacao/*.sh
docker compose up -d --build
docker compose ps                 # dvwa e ssh-alvo em execução
docker port dvwa                  # deve mostrar 127.0.0.1:80
docker port ssh-alvo              # deve mostrar 127.0.0.1:2222
sudo ss -ltnp | grep -E ':(80|2222) '   # só em 127.0.0.1, nunca em 0.0.0.0
```

- **Porta 80 ocupada?** Vê o que a usa com `sudo ss -ltnp | grep ':80 '`. Se for o nginx, pára-o com `sudo systemctl stop nginx` e impede que volte a arrancar com `sudo systemctl disable nginx` (escuta em `0.0.0.0:80`).
- **Já tens um contentor `dvwa` antigo?** Remove-o antes com `docker rm -f dvwa`.

Primeira utilização da DVWA:
1. Abre http://127.0.0.1/setup.php e clica em **Create / Reset Database**. Usa `127.0.0.1` e não `localhost`: o Firefox pode resolver `localhost` para `::1`, onde a DVWA não está publicada.
2. Entra com `admin` / `password`.
3. Copia o cookie `PHPSESSID`. No Firefox: **Shift+F9**, **Cookies**, `http://127.0.0.1`.
4. Guarda-o numa variável no terminal: `export PHPSESSID=<valor>`. Não o publiques: é um identificador de sessão.

## Ensaios

Todos os comandos correm a partir da raiz do repositório.

| # | Ensaio | Comando |
|---|---|---|
| C1 | DVWA Low: sem proteção | `./scripts/dvwa-hydra.sh low` |
| C2 | DVWA Medium: atraso de 2 s por falha | `./scripts/dvwa-hydra.sh medium` |
| C3 | DVWA High: token anti-CSRF | `./scripts/dvwa-hydra.sh high` |
| C4a | SSH: password spraying sem defesa | `./scripts/ssh-spray.sh` |
| C4b | SSH: password spraying com fail2ban | `FAIL2BAN=1 docker compose up -d --force-recreate ssh` e depois `./scripts/ssh-spray.sh` |

Para a lista curta (vídeo), junta o caminho da lista ao comando, por exemplo `./scripts/dvwa-hydra.sh medium wordlists/curta.txt`.

Resultados da primeira execução (detalhe em `resultados/resultados.csv`; as cinco repetições estão em `resultados/resumo-repeticoes.csv`):

| Ensaio | Resultado | Tentativas | Tempo |
|---|---|---|---|
| C1 | `password` identificada e confirmada | 78 | 4,371 s (2.ª execução: 4,309 s) |
| C2 | `password` identificada e confirmada | 77 | 151,550 s (cerca de 34,7 vezes o C1) |
| C3 | **falso positivo** (`12345678` dada como válida) | 4 | 0,614 s |
| C4a | `carla` / `Mudar123` na 9.ª tentativa | 27 (de 30 previstas) | 148,808 s |
| C4b | **ensaio incompleto**: bloqueio após 6 tentativas (a `carla` foi testada com `Verao2026!`, mas não com `Mudar123`) | 6 de 30 | 31,677 s |

Para repor o fail2ban sem bloqueios: `docker compose up -d --force-recreate ssh` (fica com `FAIL2BAN=0`).

## Vídeo da demonstração

O vídeo da demonstração está em [`video/demonstracao.mp4`](video/demonstracao.mp4).

## Perspetiva defensiva

Em três terminais, durante um ensaio:

```bash
sudo ./scripts/captura.sh c1-low          # grava capturas/c1-low.pcap
sudo ./scripts/suricata.sh                # Suricata com defesa/suricata/hydra.rules
tail -f /tmp/suricata-lab/fast.log        # alertas
```

Depois do ensaio:

```bash
./scripts/logs.sh dvwa     # pedidos no access.log do Apache
./scripts/logs.sh ssh      # falhas no auth.log
./scripts/logs.sh f2b      # IPs bloqueados pelo fail2ban
```

Regras Suricata: SID 9000001 (User-Agent do Hydra), 9000002 (pelo menos 10 pedidos ao formulário
em 60 s, do mesmo endereço) e 9000003 (pelo menos 10 pacotes SYN para a porta 22 em 60 s, incluindo retransmissões). As regras
contam pedidos e pacotes, não falhas de autenticação confirmadas: assinalam atividade suspeita, não
confirmam um ataque.

### Validações (27/12/2026)

| Validação | Resultado |
|---|---|
| Isolamento | Portas só em `127.0.0.1`; pelo endereço NAT, `curl` com saída 7 (SYN seguido de RST); Dockers só na rede `hydra-lab_lab` |
| Captura do C1 | `capturas/c1-low.pcap` nova: 1 747 pacotes, lida até ao fim sem erros, 152 `PHPSESSID` mascarados |
| Contagens do C1 (3 execuções) | 78 `[ATTEMPT]`; 76, 76 e 75 pedidos com `password=`, iguais na captura e no `access.log` |
| Sessão PHP (5 + 5) | Mesma sessão 4,024 ± 0,003 s; sessões diferentes 2,018 ± 0,002 s |
| SID 9000003 no C4b | 32 SYN, 21 ligações, 6 aceites, 20 ICMP de recusa, 1 alerta |
| `login-seguro.php` 1.2 | Atrasos 1, 2, 4, 8, 8 s; bloqueio; conta inexistente com o mesmo atraso; 8 pedidos em paralelo sem erros, contador em 5 (a 1.1 dava 6 erros 500 por *deadlock*) |
| `nginx-rate-limit.conf` | 10 pedidos seguidos: 4 aceites e 6 com 429; pedidos espaçados e outras páginas aceites |
| Controlos negativos | 0 alertas Suricata, 0 bloqueios fail2ban |
| Hydra Lab Report 1.1 | 33 testes OK; F1 = 1,000 (atividade suspeita), 0,889 (ritmo), 1,000 (*spraying*) em 7 janelas |

## Hydra Lab Report

```bash
cd hydra-lab-report
python3 -m unittest -v                     # testes automáticos
bash recolher-registos.sh                  # copia os registos reais para dados/ (não publicado)
```

Ver `hydra-lab-report/README.md` para a utilização completa (versão 1.1: janelas deslizantes,
normalização, avaliação com VP, VN, FP, FN, precisão, sensibilidade e F1).

## Reprodutibilidade

1. VM Ubuntu 26.04 com as versões da tabela acima, sem placas em modo *bridge* e sem reencaminhamento de portas.
2. Instalação e arranque como descrito acima; `docker compose config --quiet` valida o `docker-compose.yml`.
3. Ensaios com `./scripts/repeticoes.sh c2|c1|c3|c4a|c4b 5` (a ordem usada no relatório), com o Suricata ativo.
4. Validações: seguir `PASSOS-VALIDACAO.md`.
5. Análise: `hydra-lab-report/` (testes, registos reais e controlos).

O repositório não contém credenciais reais: as contas e palavras-passe são de teste e só existem
nos Dockers do laboratório. Os identificadores de sessão estão anonimizados nas saídas e mascarados
nas capturas publicadas (`scripts/validacao/mascarar-pcap.py`); os registos brutos (`dados/`) e as
capturas de validação com sessões ativas não são publicados (`.gitignore`).

## Remoção completa

```bash
docker compose down --rmi local --volumes  # pára e remove os contentores, a rede e a imagem SSH construída
docker rmi vulnerables/web-dvwa            # remove a imagem da DVWA
sudo rm -rf /tmp/suricata-lab              # remove os registos do Suricata
rm -f hydra.restore                        # ficheiro de retoma do Hydra, se existir
```

## Licença

O código deste repositório (scripts, configurações e Hydra Lab Report) é distribuído sob a licença MIT (ver `LICENSE`). O THC Hydra é distribuído sob AGPL-3.0 e a DVWA
sob GPL-3.0; este repositório não inclui código de nenhum dos dois.
