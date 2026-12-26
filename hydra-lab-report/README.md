# Hydra Lab Report — Sistema de Análise Defensiva de Eventos de Autenticação

Contribuição original do trabalho. Lê os registos produzidos no laboratório, correlaciona os eventos
por cenário e por endereço de origem, calcula indicadores de deteção e exporta os resultados em CSV,
JSON e HTML, com um gráfico SVG.

**Âmbito.** A ferramenta só lê ficheiros locais fornecidos pelo utilizador. Não envia pedidos de
rede, não tem funcionalidades ofensivas e mascara palavras-passe, tokens e `PHPSESSID` antes de
exportar. Os indicadores descrevem padrões nos registos e não provam, por si só, que houve um ataque.

## Requisitos

Python 3.8 ou superior, só com a biblioteca padrão (não é preciso instalar pacotes).

## Fontes suportadas

| Opção | Ficheiro | Eventos extraídos |
|---|---|---|
| `--apache` | `access.log` (formato *combined*) | pedidos ao formulário; tentativas com `password=` |
| `--auth` | `auth.log` (ISO 8601 ou syslog clássico) | `Failed password`, `Invalid user`, `Accepted` |
| `--suricata-fast` | `fast.log` | alertas (SID, origem, destino) |
| `--suricata-eve` | `eve.json` | alertas (`event_type: alert`) |
| `--fail2ban` | `fail2ban.log` | `Found`, `Ban`, `Unban` |
| `--scenarios` | JSON com janelas temporais | atribui cada evento a um cenário |

## Utilização

```bash
cd hydra-lab-report
# 1. testes automáticos
python3 -m unittest -v
# 2. exemplo com dados fictícios (endereços de documentação 198.51.100.0/24 e 203.0.113.0/24)
python3 -m hlr --apache exemplos/access.log --auth exemplos/auth.log \
  --suricata-fast exemplos/fast.log --suricata-eve exemplos/eve.json \
  --fail2ban exemplos/fail2ban.log --scenarios exemplos/cenarios.json -o saida-exemplo
# 3. dados reais do laboratório (ainda em hydra-lab-report, com os contentores em execução)
bash recolher-registos.sh                        # copia os registos para dados/
python3 janelas.py ../resultados/repeticoes/janelas.csv cenarios-lab.json   # uma janela por cenário
python3 -m hlr --apache dados/access.log --auth dados/auth.log \
  --suricata-fast dados/fast.log --fail2ban dados/fail2ban.log \
  --scenarios cenarios-lab.json -o saida-lab
```

As pastas `dados/` e `saida-*/` estão no `.gitignore`: os registos reais contêm palavras-passe no URL
e não devem ser publicados. Os ficheiros exportados já vêm mascarados.

Saídas: `eventos.csv` (eventos normalizados e mascarados), `resumo.csv` (um grupo por cenário e
origem), `relatorio.json`, `relatorio.html` e `grafico.svg`.

## Indicadores

| Indicador | Regra (limiares configuráveis) |
|---|---|
| `ritmo_elevado_de_tentativas` | pelo menos 10 tentativas e 10 tentativas/min do mesmo endereço (`--min-attempts`, `--min-rate`) |
| `padrao_password_spraying` | falhas SSH em 3 ou mais utilizadores (`--spray-users`), com no máximo 3 falhas por utilizador (`--spray-max-per-user`); cf. MITRE DET0487. Com uma lista de *spraying* de N palavras-passe, cada utilizador pode ter N falhas: no laboratório, N = 5, pelo que o limiar por omissão pode não assinalar o C4a |
| `user_agent_de_ferramenta` | User-Agent com `hydra`, `medusa`, `patator`, `ncrack` ou `burp` |
| `credenciais_expostas_no_url` | pedidos GET com `password=` no URL registados pelo servidor |
| `sucesso_apos_falhas` | `Accepted` do mesmo endereço depois de falhas |
| `endereco_bloqueado` | evento `Ban` do fail2ban |
| `alerta_ids` | pelo menos um alerta Suricata |

## Arquitetura

```
hlr/
  parsers.py    leitura e normalização (Event), com contagem de linhas ignoradas
  sanitize.py   mascaramento de palavras-passe, tokens e PHPSESSID
  analysis.py   cenários, correlação por (cenário, origem) e indicadores
  report.py     exportação CSV, JSON, HTML e SVG
  cli.py        linha de comandos e tratamento de erros
tests/          testes unittest sobre os dados de exemplo
exemplos/       dados fictícios
```

## Limitações

- O `access.log` não indica se uma tentativa HTTP foi aceite; conta-se a tentativa, não o resultado.
- As datas sem fuso horário são tratadas como UTC (fuso dos contentores do laboratório).
- As janelas dos cenários vêm do `janelas.csv` do `scripts/repeticoes.sh` (ou são definidas à mão a partir das horas dos ensaios); eventos fora das janelas ficam em `sem-cenario`. Com horas truncadas ao segundo, execuções com menos de 1 s não podem ser separadas: nesse caso, use-se uma janela por cenário (omissão do `janelas.py`).
- O caminho do `fail2ban.log` dentro do contentor `ssh-alvo` não foi verificado; se `dados/fail2ban.log` ficar vazio, usar `docker exec ssh-alvo fail2ban-client status sshd` como evidência.
