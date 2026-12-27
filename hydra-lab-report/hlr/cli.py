"""Linha de comandos do Hydra Lab Report."""

import argparse
import os
import sys

from . import __version__
from .analysis import (Thresholds, assign_scenarios, evaluate, load_scenarios, scenario_totals,
                       summarise)
from .parsers import (ParseStats, merge_overlapping, parse_apache, parse_auth, parse_fail2ban,
                      parse_suricata_eve, parse_suricata_fast)
from .report import export_all


def _read(path):
    """Lê um ficheiro de texto; caracteres inválidos são substituídos em vez de interromper."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.readlines()


def build_parser():
    p = argparse.ArgumentParser(
        prog="hydra-lab-report",
        description="Análise defensiva de registos de autenticação do laboratório (só ficheiros locais).")
    p.add_argument("--apache", action="append", default=[], help="access.log do Apache (pode repetir)")
    p.add_argument("--auth", action="append", default=[], help="auth.log do OpenSSH (pode repetir)")
    p.add_argument("--suricata-fast", action="append", default=[], help="fast.log do Suricata")
    p.add_argument("--suricata-eve", action="append", default=[], help="eve.json do Suricata")
    p.add_argument("--fail2ban", action="append", default=[], help="fail2ban.log")
    p.add_argument("--scenarios", help="JSON com as janelas temporais (e, opcionalmente, rótulos)")
    p.add_argument("--year", type=int, help="ano para auth.log no formato syslog clássico")
    p.add_argument("--margin", type=float, default=1.0,
                   help="tolerância, em segundos, na atribuição às janelas (omissão: 1)")
    p.add_argument("--min-attempts", type=int, default=10, help="limiar de tentativas (omissão: 10)")
    p.add_argument("--min-rate", type=float, default=10.0,
                   help="limiar de tentativas em 60 s, janela deslizante (omissão: 10)")
    p.add_argument("--spray-users", type=int, default=3, help="utilizadores distintos para spraying (3)")
    p.add_argument("--spray-min-failures", type=int, default=5, help="falhas na janela para spraying (5)")
    p.add_argument("--spray-alternation", type=float, default=0.6,
                   help="fração mínima de falhas consecutivas com utilizador diferente (0.6)")
    p.add_argument("--spray-window", type=float, default=600.0,
                   help="janela deslizante do spraying, em segundos (600)")
    p.add_argument("--success-min-failures", type=int, default=3,
                   help="falhas antes de um sucesso para 'sucesso_apos_falhas' (3)")
    p.add_argument("-o", "--out", default="saida", help="pasta de saída (omissão: saida)")
    p.add_argument("--version", action="version", version="%(prog)s " + __version__)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    sources = {"apache": args.apache, "openssh": args.auth, "suricata_fast": args.suricata_fast,
               "suricata_eve": args.suricata_eve, "fail2ban": args.fail2ban}
    if not any(sources.values()):
        print("Erro: indique pelo menos um ficheiro de registo (ver --help).", file=sys.stderr)
        return 2

    readers = {
        "apache": lambda lines, st: parse_apache(lines, stats=st),
        "openssh": lambda lines, st: parse_auth(lines, year=args.year, stats=st),
        "suricata_fast": lambda lines, st: parse_suricata_fast(lines, stats=st),
        "suricata_eve": lambda lines, st: parse_suricata_eve(lines, stats=st),
        "fail2ban": lambda lines, st: parse_fail2ban(lines, stats=st),
    }
    events, stats = [], {}
    for name, paths in sources.items():
        st = stats.setdefault(name, ParseStats())
        if not paths:
            continue
        for path in paths:
            if not os.path.isfile(path):
                print("Erro: ficheiro não encontrado: %s" % path, file=sys.stderr)
                return 2
        lines, st.duplicates = merge_overlapping([_read(p) for p in paths])
        events.extend(readers[name](lines, st))

    try:
        scenarios = load_scenarios(args.scenarios) if args.scenarios else []
    except (OSError, ValueError) as exc:
        print("Erro no ficheiro de cenários: %s" % exc, file=sys.stderr)
        return 2
    assign_scenarios(events, scenarios, margin=args.margin)
    events.sort(key=lambda e: e.timestamp)
    th = Thresholds(brute_force_attempts=args.min_attempts, brute_force_rate_min=args.min_rate,
                    spraying_users=args.spray_users, spraying_min_failures=args.spray_min_failures,
                    spraying_alternation=args.spray_alternation, spraying_window_s=args.spray_window,
                    success_min_failures=args.success_min_failures, scenario_margin_s=args.margin)
    summaries = summarise(events, th)
    totals = scenario_totals(events)
    metrics, details = evaluate(summaries, scenarios)
    # Só se registam os nomes dos ficheiros, não os caminhos completos (podem conter o nome do utilizador).
    inputs = {k: [os.path.basename(p) for p in v] for k, v in sources.items() if v}
    export_all(args.out, events, summaries, totals, stats, inputs, th, metrics, details)

    print("Eventos analisados: %d em %d grupos (janela, origem)." % (len(events), len(summaries)))
    for s in summaries:
        print("  %-12s %-16s %s" % (s.scenario, s.src_ip, ", ".join(s.indicators) or "sem indicadores"))
    skipped = sum(s.skipped for s in stats.values())
    dups = sum(s.duplicates for s in stats.values())
    if skipped:
        print("Aviso: %d linhas ignoradas por formato desconhecido (ver relatorio.json)." % skipped)
    if dups:
        print("Aviso: %d linhas repetidas entre ficheiros da mesma fonte foram descartadas." % dups)
    if metrics:
        print("Avaliação com %d janelas rotuladas:" % len(details))
        for m in metrics:
            print("  %-28s VP=%d VN=%d FP=%d FN=%d precisão=%s sensibilidade=%s F1=%s" % (
                m["avaliacao"], m["VP"], m["VN"], m["FP"], m["FN"], m["precisao"], m["sensibilidade"], m["f1"]))
    print("Resultados em %s/: eventos.csv, resumo.csv, relatorio.json, relatorio.html, grafico.svg%s"
          % (args.out, ", metricas.csv, avaliacao.csv" if metrics else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
