"""Linha de comandos do Hydra Lab Report."""

import argparse
import os
import sys

from . import __version__
from .analysis import Thresholds, assign_scenarios, load_scenarios, scenario_totals, summarise
from .parsers import (ParseStats, parse_apache, parse_auth, parse_fail2ban, parse_suricata_eve,
                      parse_suricata_fast)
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
    p.add_argument("--scenarios", help="JSON com as janelas temporais de cada cenário")
    p.add_argument("--year", type=int, help="ano para auth.log no formato syslog clássico")
    p.add_argument("--min-attempts", type=int, default=10, help="limiar de tentativas (omissão: 10)")
    p.add_argument("--min-rate", type=float, default=10.0, help="limiar de tentativas/min (omissão: 10)")
    p.add_argument("--spray-users", type=int, default=3, help="utilizadores distintos para spraying (3)")
    p.add_argument("--spray-max-per-user", type=int, default=3,
                   help="máximo de falhas por utilizador para spraying (3)")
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
        for path in paths:
            if not os.path.isfile(path):
                print("Erro: ficheiro não encontrado: %s" % path, file=sys.stderr)
                return 2
            events.extend(readers[name](_read(path), st))

    try:
        scenarios = load_scenarios(args.scenarios) if args.scenarios else []
    except (OSError, ValueError) as exc:
        print("Erro no ficheiro de cenários: %s" % exc, file=sys.stderr)
        return 2
    assign_scenarios(events, scenarios)
    events.sort(key=lambda e: e.timestamp)
    th = Thresholds(brute_force_attempts=args.min_attempts, brute_force_rate_min=args.min_rate,
                    spraying_users=args.spray_users, spraying_max_per_user=args.spray_max_per_user)
    summaries = summarise(events, th)
    totals = scenario_totals(events)
    # Só se registam os nomes dos ficheiros, não os caminhos completos (podem conter o nome do utilizador).
    inputs = {k: [os.path.basename(p) for p in v] for k, v in sources.items() if v}
    export_all(args.out, events, summaries, totals, stats, inputs)

    print("Eventos analisados: %d em %d grupos (cenário, origem)." % (len(events), len(summaries)))
    for s in summaries:
        print("  %-12s %-16s %s" % (s.scenario, s.src_ip, ", ".join(s.indicators) or "sem indicadores"))
    skipped = sum(s.skipped for s in stats.values())
    if skipped:
        print("Aviso: %d linhas ignoradas por formato desconhecido (ver relatorio.json)." % skipped)
    print("Resultados em %s/: eventos.csv, resumo.csv, relatorio.json, relatorio.html, grafico.svg" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
