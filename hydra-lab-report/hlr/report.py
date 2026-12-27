"""Exportação dos resultados: CSV, JSON e HTML (com gráfico SVG gerado sem dependências)."""

import csv
import dataclasses
import html
import json
import os
from datetime import datetime, timezone

from . import __version__

INDICATOR_TEXT = {
    "ritmo_elevado_de_tentativas": "Pico de tentativas em 60 s acima do limiar",
    "padrao_password_spraying": "Falhas alternadas entre várias contas numa janela deslizante (DET0487)",
    "user_agent_de_ferramenta": "User-Agent de ferramenta conhecida",
    "credenciais_expostas_no_url": "Palavras-passe no URL registadas pelo servidor",
    "sucesso_apos_falhas": "Autenticação aceite depois de várias falhas do mesmo endereço",
    "endereco_bloqueado": "Endereço bloqueado pelo fail2ban",
    "alerta_ids": "Alertas do Suricata",
}

_KIND_COLORS = {
    "http_auth_attempt": "#4e79a7", "http_request": "#a0cbe8", "ssh_failed": "#f28e2b",
    "ssh_invalid_user": "#ffbe7d", "ssh_accepted": "#59a14f", "ids_alert": "#e15759",
    "f2b_found": "#b07aa1", "f2b_ban": "#9c755f", "f2b_unban": "#bab0ac",
}


def write_csv(path, rows):
    rows = list(rows)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        if not rows:
            fh.write("")
            return
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def build_document(events, summaries, totals, stats, inputs, thresholds=None, metrics=None, details=None):
    return {
        "tool": "Hydra Lab Report", "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "inputs": inputs,
        "thresholds": dataclasses.asdict(thresholds) if thresholds is not None else {},
        "parse_stats": {k: {"parsed": s.parsed, "skipped": s.skipped, "duplicates": s.duplicates,
                            "errors": s.errors} for k, s in stats.items()},
        "totals_by_scenario": totals,
        "groups": [s.as_row() for s in summaries],
        "event_count": len(events),
        "evaluation": {"unit": "janela rotulada", "metrics": metrics or [], "windows": details or []},
    }


def write_json(path, document):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(document, fh, ensure_ascii=False, indent=2)


def svg_stacked_bars(totals, width=720, bar_h=26):
    """Barras horizontais empilhadas: eventos por cenário e tipo."""
    scenarios = list(totals.keys())
    if not scenarios:
        return "<p>Sem eventos.</p>"
    kinds = sorted({k for c in totals.values() for k in c})
    max_total = max(sum(c.values()) for c in totals.values()) or 1
    left, top, chart_w = 110, 30, width - 140
    height = top + len(scenarios) * (bar_h + 10) + 30 + 20 * ((len(kinds) + 3) // 4)
    out = ['<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" font-family="sans-serif" font-size="12">'
           % (width, height)]
    for i, sc in enumerate(scenarios):
        y = top + i * (bar_h + 10)
        out.append('<text x="%d" y="%d" text-anchor="end">%s</text>' % (left - 8, y + bar_h * 0.65, html.escape(sc)))
        x = left
        for k in kinds:
            v = totals[sc].get(k, 0)
            if not v:
                continue
            w = chart_w * v / max_total
            out.append('<rect x="%.1f" y="%d" width="%.1f" height="%d" fill="%s"><title>%s: %d</title></rect>'
                       % (x, y, w, bar_h, _KIND_COLORS.get(k, "#999"), k, v))
            x += w
        out.append('<text x="%.1f" y="%d">%d</text>' % (x + 4, y + bar_h * 0.65, sum(totals[sc].values())))
    ly = top + len(scenarios) * (bar_h + 10) + 10
    for j, k in enumerate(kinds):
        lx = left + (j % 4) * 150
        yy = ly + (j // 4) * 20
        out.append('<rect x="%d" y="%d" width="12" height="12" fill="%s"/><text x="%d" y="%d">%s</text>'
                   % (lx, yy, _KIND_COLORS.get(k, "#999"), lx + 16, yy + 10, k))
    out.append("</svg>")
    return "\n".join(out)


def write_html(path, document, summaries, totals):
    e = html.escape
    rows = []
    for s in summaries:
        ind = "<br>".join(e(INDICATOR_TEXT.get(i, i)) for i in s.indicators) or "—"
        alerts = ", ".join("SID %s: %d" % (k, v) for k, v in sorted(s.ids_alerts.items())) or "—"
        status = ", ".join("%s: %d" % (k, v) for k, v in sorted(s.http_status.items())) or "—"
        rows.append("<tr><td>%s</td><td>%s</td><td>%d</td><td>%s</td><td>%d (%d inexistentes)</td><td>%d</td>"
                    "<td>%d</td><td>%d</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                        e(s.scenario), e(s.src_ip), s.http_auth_attempts, e(status), s.ssh_failed,
                        s.ssh_failed_invalid_user, s.distinct_users, s.ssh_accepted, s.peak_attempts_60s,
                        alerts, e(s.banned_at or "—"), ind))
    stats_rows = "".join("<tr><td>%s</td><td>%d</td><td>%d</td><td>%d</td></tr>"
                         % (e(k), v["parsed"], v["skipped"], v.get("duplicates", 0))
                         for k, v in document["parse_stats"].items())
    ev_doc = document.get("evaluation", {})
    fmt = lambda v: "—" if v is None else ("%.3f" % v).replace(".", ",")
    metric_rows = "".join("<tr><td>%s</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%s</td>"
                          "<td>%s</td><td>%s</td></tr>" % (e(m["avaliacao"]), m["n"], m["VP"], m["VN"], m["FP"],
                                                          m["FN"], fmt(m["precisao"]), fmt(m["sensibilidade"]),
                                                          fmt(m["f1"]))
                          for m in ev_doc.get("metrics", []))
    if metric_rows:
        metrics_html = ("<h2>Avaliação com janelas rotuladas</h2><p class=\"note\">Unidade: a janela. Positivo = "
                        "janela rotulada como ataque (ou como spraying, no indicador de spraying).</p>"
                        "<table><tr><th>Avaliação</th><th>Janelas</th><th>VP</th><th>VN</th><th>FP</th><th>FN</th>"
                        "<th>Precisão</th><th>Sensibilidade</th><th>F1</th></tr>%s</table>" % metric_rows)
    else:
        metrics_html = "<p class=\"note\">Sem janelas rotuladas: não foram calculadas métricas.</p>"
    page = """<!DOCTYPE html>
<html lang="pt-PT"><head><meta charset="utf-8"><title>Hydra Lab Report</title>
<style>body{font-family:sans-serif;max-width:1100px;margin:2em auto;color:#222}
table{border-collapse:collapse;width:100%%;font-size:13px}th,td{border:1px solid #ccc;padding:4px 6px;text-align:left;vertical-align:top}
th{background:#f0f0f0}.note{color:#555;font-size:13px}</style></head><body>
<h1>Hydra Lab Report — análise defensiva</h1>
<p class="note">Gerado em %s pela versão %s. Dados exclusivamente do laboratório local; palavras-passe e
identificadores de sessão mascarados. Os indicadores assinalam atividade suspeita nos registos; não confirmam,
por si só, um ataque. O access.log não indica se uma tentativa HTTP foi aceite.</p>
<h2>Eventos por cenário</h2>%s
<h2>Correlação por cenário e endereço de origem</h2>
<table><tr><th>Janela</th><th>Origem</th><th>Pedidos com password=</th><th>Códigos HTTP</th><th>Falhas SSH</th>
<th>Utilizadores distintos</th><th>SSH aceites</th><th>Pico em 60 s</th><th>Alertas IDS</th><th>Bloqueio fail2ban</th>
<th>Indicadores</th></tr>
%s</table>
%s
<h2>Leitura dos ficheiros</h2><table><tr><th>Fonte</th><th>Linhas lidas</th><th>Linhas ignoradas</th>
<th>Cópias descartadas</th></tr>%s</table>
</body></html>""" % (e(document["generated_at"]), e(document["version"]), svg_stacked_bars(totals),
                     "\n".join(rows), metrics_html, stats_rows)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(page)


def export_all(outdir, events, summaries, totals, stats, inputs, thresholds=None, metrics=None, details=None):
    os.makedirs(outdir, exist_ok=True)
    document = build_document(events, summaries, totals, stats, inputs, thresholds, metrics, details)
    if metrics:
        write_csv(os.path.join(outdir, "metricas.csv"), metrics)
        write_csv(os.path.join(outdir, "avaliacao.csv"), details)
    write_csv(os.path.join(outdir, "eventos.csv"), (ev.as_row() for ev in events))
    write_csv(os.path.join(outdir, "resumo.csv"), (s.as_row() for s in summaries))
    write_json(os.path.join(outdir, "relatorio.json"), document)
    write_html(os.path.join(outdir, "relatorio.html"), document, summaries, totals)
    with open(os.path.join(outdir, "grafico.svg"), "w", encoding="utf-8") as fh:
        fh.write(svg_stacked_bars(totals))
    return document
