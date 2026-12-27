# Hydra Lab Report — Sistema de Análise Defensiva de Eventos de Autenticação

Contribuição original do trabalho (versão 1.1). Lê os registos produzidos no laboratório, normaliza e
correlaciona os eventos por janela temporal e por endereço de origem, calcula indicadores de deteção,
avalia-os contra janelas rotuladas (ataque ou atividade legítima) e exporta os resultados em CSV,
JSON e HTML, com um gráfico SVG.

**Âmbito.** A ferramenta só lê ficheiros locais fornecidos pelo utilizador. Não envia pedidos de
rede, não tem funcionalidades ofensivas e mascara palavras-passe, tokens, `PHPSESSID` e cabeçalhos
`Authorization` antes de exportar. Os indicadores **assinalam atividade suspeita**; não confirmam, por
si só, que houve um ataque. A confirmação exige o contexto (por exemplo, a credencial testada e o
resultado na aplicação).

## Requisitos

Python 3.8 ou superior, só com a biblioteca padrão (não é preciso instalar pacotes).

## Arquitetura

```
registos locais ──► parsers.py ──► analysis.py ──────────────► report.py
Apache, OpenSSH,    normalização   janelas temporais,          CSV, JSON,
Suricata,           (UTC, IPv4,    correlação por origem,      HTML, SVG
fail2ban            cópias,        janelas deslizantes,
                    repetições)    indicadores, avaliação
                         │
                         └── sanitize.py: mascaramento antes de qualquer exportação
```

| Ficheiro | Função |
|---|---|
| `hlr/parsers.py` | leitura e normalização (`Event`), linhas inválidas contadas e ignoradas |
| `hlr/sanitize.py` | mascaramento de palavras-passe, tokens, `PHPSESSID` e `Authorization` |
| `hlr/analysis.py` | atribuição às janelas, correlação por (janela, origem), indicadores, avaliação |
| `hlr/report.py` | exportação CSV, JSON, HTML e SVG |
| `hlr/cli.py` | linha de comandos e tratamento de erros |
| `janelas.py` | cria o ficheiro de janelas (com rótulos) a partir dos `janelas.csv` |
| `recolher-registos.sh` | copia os registos dos contentores e do Suricata para `dados/` |
| `tests/test_hlr.py` | 33 testes `unittest` com dados fictícios |
| `exemplos/` | dados fictícios (endereços de documentação 198.51.100.0/24 e 203.0.113.0/24) |

## Fontes suportadas

| Opção | Ficheiro | Eventos extraídos |
|---|---|---|
| `--apache` | `access.log` (formato *combined*) | pedidos ao formulário; tentativas com `password=`; código HTTP |
| `--auth` | `auth.log` (ISO 8601 ou syslog clássico) | `Failed password`, `Invalid user`, `Accepted`, `message repeated N times` |
| `--suricata-fast` | `fast.log` | alertas (SID, origem, destino) |
| `--suricata-eve` | `eve.json` | alertas (`event_type: alert`) |
| `--fail2ban` | `fail2ban.log` | `Found`, `Ban`, `Unban` (com milissegundos) |
| `--scenarios` | JSON com janelas temporais | atribui cada evento a uma janela; rótulos opcionais |

## Normalização e qualidade dos dados

- **Datas:** tudo em UTC. Os formatos sem fuso horário (`fast.log`, `fail2ban.log`, syslog clássico)
  são interpretados como UTC, o fuso dos contentores do laboratório.
- **Endereços:** IPv4 escrito como IPv6 (`::ffff:172.30.0.1`) passa a IPv4.
- **Atribuição às janelas:** com `--margin` (omissão 1 s), um evento até 1 s fora de uma janela
  também lhe é atribuído, porque o `access.log` e o syslog só têm resolução ao segundo. Se couber em
  várias janelas, fica na mais próxima (em empate, na que começa mais tarde).
- **Eventos repetidos e independentes:** uma linha idêntica a outra de um ficheiro anterior da mesma
  fonte é uma cópia (por exemplo, o mesmo `auth.log` recolhido duas vezes) e é descartada; linhas
  repetidas no mesmo ficheiro são eventos independentes. `message repeated N times` dá origem a N
  eventos. A linha `Invalid user` descreve a mesma tentativa que a linha `Failed password for invalid
  user` seguinte e não é contada como uma tentativa nova.
- **Formatos inválidos:** linhas sem formato reconhecido, com datas inválidas ou JSON inválido são
  contadas em `relatorio.json` (`parse_stats`) e ignoradas; linhas com mais de 8192 caracteres são
  truncadas.

## Indicadores

| Indicador | Regra (limiares configuráveis) |
|---|---|
| `ritmo_elevado_de_tentativas` | pelo menos 10 tentativas na janela e pelo menos 10 em algum intervalo de 60 s, janela deslizante (`--min-attempts`, `--min-rate`) |
| `padrao_password_spraying` | numa janela deslizante de 600 s (`--spray-window`): pelo menos 5 falhas (`--spray-min-failures`), em pelo menos 3 contas (`--spray-users`), com pelo menos 60 % de falhas consecutivas em contas diferentes (`--spray-alternation`); cf. MITRE DET0487 |
| `user_agent_de_ferramenta` | User-Agent com `hydra`, `medusa`, `patator`, `ncrack` ou `burp` |
| `credenciais_expostas_no_url` | pedidos GET com `password=` no URL registados pelo servidor (fraqueza da aplicação, não do utilizador) |
| `sucesso_apos_falhas` | `Accepted` do mesmo endereço depois de pelo menos 3 falhas na janela deslizante (`--success-min-failures`) |
| `endereco_bloqueado` | evento `Ban` do fail2ban |
| `alerta_ids` | pelo menos um alerta Suricata |

A alternância distingue o *spraying* (o Hydra com `-u` muda de conta em cada tentativa: alternância
próxima de 1) da força bruta contra uma conta (alternância 0), qualquer que seja o número de falhas
por conta. A versão 1.0 usava um máximo de 3 falhas por conta e não assinalava o C4a (5 falhas por
conta).

## Avaliação com janelas rotuladas

Se as janelas tiverem `"label": "ataque"` ou `"label": "legitimo"` (e, nos ataques, `"technique":
"brute_force"` ou `"spraying"`), a ferramenta calcula, por janela, VP, VN, FP e FN, precisão,
sensibilidade e F1 para três avaliações:

| Avaliação | Previsto positivo | Classe positiva |
|---|---|---|
| `atividade_suspeita` | qualquer indicador exceto `credenciais_expostas_no_url` | janela de ataque |
| `ritmo_elevado_de_tentativas` | o indicador | janela de ataque |
| `padrao_password_spraying` | o indicador | janela de ataque com técnica `spraying` |

O `janelas.py` cria os rótulos: `c1`–`c3` ataque/brute_force, `c4a` e `c4b` ataque/spraying, ensaios
cujo nome começa por `legit` ou `controlo` legítimo. Com poucas janelas, as métricas descrevem estes
ensaios e não estimam o desempenho noutros ambientes.

## Utilização

```bash
cd hydra-lab-report
# 1. testes automáticos
python3 -m unittest -v
# 2. exemplo com dados fictícios
python3 -m hlr --apache exemplos/access.log --auth exemplos/auth.log \
  --suricata-fast exemplos/fast.log --suricata-eve exemplos/eve.json \
  --fail2ban exemplos/fail2ban.log --scenarios exemplos/cenarios.json -o saida-exemplo
# 3. dados reais do laboratório (com os contentores em execução)
bash recolher-registos.sh
python3 janelas.py ../resultados/repeticoes/janelas.csv ../resultados/controlos/janelas.csv \
  cenarios-lab.json --por-execucao
# o auth.log e o fail2ban.log do SSH são guardados por execução (o Docker é recriado em cada uma)
ARGS=""
for f in ../resultados/repeticoes/c4*-auth.log ../resultados/controlos/*-auth.log; do
  [ -f "$f" ] && ARGS="$ARGS --auth $f"; done
for f in ../resultados/repeticoes/c4*-fail2ban.log ../resultados/controlos/*-fail2ban.log; do
  [ -s "$f" ] && ARGS="$ARGS --fail2ban $f"; done
python3 -m hlr --apache dados/access.log $ARGS --suricata-fast dados/fast.log \
  --scenarios cenarios-lab.json -o saida-lab
```

As pastas `dados/` e `saida-*/` estão no `.gitignore`: os registos reais contêm palavras-passe no URL
e não devem ser publicados. Os ficheiros exportados já vêm mascarados.

Saídas: `eventos.csv` (eventos normalizados e mascarados), `resumo.csv` (um grupo por janela e
origem), `relatorio.json`, `relatorio.html`, `grafico.svg` e, com janelas rotuladas, `metricas.csv` e
`avaliacao.csv`.

## Limitações

- O `access.log` não indica se uma tentativa HTTP foi aceite; conta-se a tentativa, não o resultado.
  O código HTTP ajuda (no C3, 302 do redirecionamento do token), mas não substitui o registo da aplicação.
- Execuções com menos de 1 s cujas horas foram gravadas ao segundo (o C3 das repetições originais)
  não podem ser separadas com rigor; o `scripts/repeticoes.sh` grava agora microssegundos.
- Os indicadores dependem dos limiares: um ataque mais lento do que a janela deslizante, ou
  distribuído por vários endereços, não é assinalado.
- O caminho do `fail2ban.log` dentro do contentor `ssh-alvo` não foi verificado; se `dados/fail2ban.log`
  ficar vazio, usar `docker exec ssh-alvo fail2ban-client status sshd` como evidência.
