"""Correlação de eventos, indicadores de deteção e avaliação.

Os eventos são atribuídos a janelas temporais (ficheiro JSON de cenários) e
agrupados por janela e endereço de origem. Para cada grupo calculam-se
contagens, ritmo e indicadores. Os indicadores descrevem padrões observados nos
registos: assinalam atividade suspeita, mas não confirmam por si só que houve
um ataque, e os limiares são configuráveis.

Quando as janelas têm rótulo ("ataque" ou "legitimo"), evaluate() compara os
indicadores com os rótulos e calcula VP, VN, FP, FN, precisão, sensibilidade
e F1, usando a janela como unidade de avaliação.
"""

import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

# User-Agents por omissão de ferramentas conhecidas (fáceis de alterar pelo atacante).
TOOL_USER_AGENTS = ("hydra", "medusa", "patator", "ncrack", "burp")

# Indicadores que contam como "atividade suspeita". A exposição de credenciais no URL
# descreve uma fraqueza da aplicação, não o comportamento de quem a usa, e fica de fora.
SUSPICIOUS = ("ritmo_elevado_de_tentativas", "padrao_password_spraying", "user_agent_de_ferramenta",
              "sucesso_apos_falhas", "endereco_bloqueado", "alerta_ids")

LABELS = ("ataque", "legitimo")


@dataclass
class Thresholds:
    brute_force_attempts: int = 10      # tentativas do mesmo endereço na janela de análise
    brute_force_rate_min: float = 10.0  # tentativas em qualquer intervalo de 60 s (pico)
    spraying_users: int = 3             # utilizadores distintos na janela deslizante
    spraying_min_failures: int = 5      # falhas na janela deslizante
    spraying_alternation: float = 0.6   # fração de falhas consecutivas com utilizador diferente
    spraying_window_s: float = 600.0    # janela deslizante (10 min, como o findtime do fail2ban)
    success_min_failures: int = 3       # falhas antes de um sucesso para "sucesso_apos_falhas"
    scenario_margin_s: float = 1.0      # tolerância na atribuição às janelas (registos ao segundo)


@dataclass
class Scenario:
    sid: str
    start: datetime
    end: datetime
    description: str = ""
    label: str = ""        # "ataque", "legitimo" ou vazio (sem avaliação)
    technique: str = ""    # ex.: brute_force, spraying

    def contains(self, ts, margin=0.0):
        return (self.start.timestamp() - margin) <= ts.timestamp() <= (self.end.timestamp() + margin)

    def distance(self, ts):
        t = ts.timestamp()
        if t < self.start.timestamp():
            return self.start.timestamp() - t
        if t > self.end.timestamp():
            return t - self.end.timestamp()
        return 0.0


def _parse_dt(value):
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def load_scenarios(path):
    """Lê o ficheiro de cenários:
    {"scenarios": [{"id", "start", "end", "description", "label", "technique"}]}."""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    scenarios = []
    for item in data.get("scenarios", []):
        try:
            sc = Scenario(item["id"], _parse_dt(item["start"]), _parse_dt(item["end"]),
                          item.get("description", ""), item.get("label", ""), item.get("technique", ""))
        except (KeyError, ValueError, TypeError) as exc:
            raise ValueError("cenário inválido %r: %s" % (item, exc)) from exc
        if sc.end < sc.start:
            raise ValueError("cenário %s termina antes de começar" % sc.sid)
        if sc.label and sc.label not in LABELS:
            raise ValueError("cenário %s: rótulo %r inválido (use %s)" % (sc.sid, sc.label, ", ".join(LABELS)))
        scenarios.append(sc)
    return scenarios


def assign_scenarios(events, scenarios, margin=0.0):
    """Preenche Event.scenario; eventos fora de todas as janelas ficam em 'sem-cenario'.

    Com margin > 0, um evento até margin segundos fora de uma janela também lhe é
    atribuído (os registos com resolução ao segundo truncam a hora). Se o evento
    couber em várias janelas, fica na mais próxima; em caso de empate, na que
    começa mais tarde, porque a hora truncada é anterior à hora real.
    """
    for ev in events:
        candidates = [sc for sc in scenarios if sc.contains(ev.timestamp, margin)]
        if not candidates:
            ev.scenario = "sem-cenario"
            continue
        best = min(candidates, key=lambda sc: (sc.distance(ev.timestamp), -sc.start.timestamp()))
        ev.scenario = best.sid
    return events


def peak_in_window(times, window_s):
    """Maior número de instantes num intervalo de window_s segundos (janela deslizante)."""
    ts = sorted(t.timestamp() for t in times)
    best, j = 0, 0
    for i, t in enumerate(ts):
        while ts[j] < t - window_s:
            j += 1
        best = max(best, i - j + 1)
    return best


def spraying_windows(failures, th):
    """Procura, numa janela deslizante, o padrão de password spraying.

    failures: lista ordenada de (instante, utilizador) das falhas de um endereço.
    Devolve o melhor resultado encontrado: dict com falhas, utilizadores e alternância
    (fração de pares consecutivos com utilizador diferente) e se o padrão foi encontrado.
    Força bruta contra uma conta tem alternância 0; o spraying com -u do Hydra tem
    alternância próxima de 1, qualquer que seja o número de falhas por conta.
    """
    best = {"failures": 0, "users": 0, "alternation": 0.0, "match": False}
    j = 0
    for i in range(len(failures)):
        t_end = failures[i][0].timestamp()
        while failures[j][0].timestamp() < t_end - th.spraying_window_s:
            j += 1
        win = failures[j:i + 1]
        n = len(win)
        users = len({u for _, u in win})
        changes = sum(1 for a, b in zip(win, win[1:]) if a[1] != b[1])
        alternation = changes / (n - 1) if n > 1 else 0.0
        match = (n >= th.spraying_min_failures and users >= th.spraying_users
                 and alternation >= th.spraying_alternation)
        candidate = {"failures": n, "users": users, "alternation": round(alternation, 3), "match": match}
        if (match, n) > (best["match"], best["failures"]):
            best = candidate
    return best


@dataclass
class GroupSummary:
    scenario: str
    src_ip: str
    first_seen: str = ""
    last_seen: str = ""
    duration_s: float = 0.0
    http_requests: int = 0
    http_auth_attempts: int = 0
    http_status: dict = field(default_factory=dict)
    credentials_in_url: int = 0
    ssh_failed: int = 0
    ssh_failed_invalid_user: int = 0
    ssh_invalid_user_lines: int = 0
    ssh_accepted: int = 0
    ssh_repeated: int = 0
    distinct_users: int = 0
    ids_alerts: dict = field(default_factory=dict)
    f2b_found: int = 0
    f2b_bans: int = 0
    banned_at: str = ""
    tool_user_agent: bool = False
    attempts: int = 0
    attempts_per_min: float = 0.0
    peak_attempts_60s: int = 0
    spray_failures: int = 0
    spray_users: int = 0
    spray_alternation: float = 0.0
    indicators: list = field(default_factory=list)

    def as_row(self):
        row = dict(self.__dict__)
        row["ids_alerts"] = ";".join("%s:%d" % (k, v) for k, v in sorted(self.ids_alerts.items()))
        row["http_status"] = ";".join("%s:%d" % (k, v) for k, v in sorted(self.http_status.items()))
        row["indicators"] = ";".join(self.indicators)
        return row


def summarise(events, thresholds=None):
    """Agrupa por (janela, endereço) e calcula indicadores."""
    th = thresholds or Thresholds()
    groups = defaultdict(list)
    for ev in events:
        groups[(ev.scenario, ev.src_ip)].append(ev)

    summaries = []
    for (scenario, ip), evs in sorted(groups.items()):
        evs.sort(key=lambda e: e.timestamp)
        g = GroupSummary(scenario, ip)
        g.first_seen = evs[0].timestamp.isoformat()
        g.last_seen = evs[-1].timestamp.isoformat()
        g.duration_s = round((evs[-1].timestamp - evs[0].timestamp).total_seconds(), 3)
        kinds = Counter(e.kind for e in evs)
        g.http_requests = kinds["http_request"]
        g.http_auth_attempts = kinds["http_auth_attempt"]
        g.http_status = dict(Counter(str(e.status) for e in evs if e.kind == "http_auth_attempt"))
        g.credentials_in_url = kinds["http_auth_attempt"]     # pedidos GET com password= no URL
        ssh_fail = [e for e in evs if e.kind == "ssh_failed"]
        g.ssh_failed = len(ssh_fail)
        g.ssh_failed_invalid_user = sum(1 for e in ssh_fail if e.invalid_user)
        g.ssh_invalid_user_lines = kinds["ssh_invalid_user"]   # a mesma tentativa, não se soma
        g.ssh_accepted = kinds["ssh_accepted"]
        g.ssh_repeated = sum(1 for e in evs if e.repeated)
        g.f2b_found = kinds["f2b_found"]
        g.f2b_bans = kinds["f2b_ban"]
        bans = [e for e in evs if e.kind == "f2b_ban"]
        g.banned_at = bans[0].timestamp.isoformat() if bans else ""
        g.ids_alerts = dict(Counter(str(e.sid) for e in evs if e.kind == "ids_alert"))
        g.tool_user_agent = any(ua in e.detail.lower() for e in evs if e.source == "apache"
                                for ua in TOOL_USER_AGENTS)
        g.distinct_users = len({e.user for e in ssh_fail})

        # Tentativas de autenticação: pedidos com password=, falhas e sucessos SSH.
        # As linhas "Invalid user" descrevem uma falha já contada e não entram.
        attempt_ev = [e for e in evs if e.kind in ("http_auth_attempt", "ssh_failed", "ssh_accepted")]
        g.attempts = len(attempt_ev)
        minutes = max(g.duration_s / 60.0, 1 / 60.0)     # evita divisão por zero
        g.attempts_per_min = round(g.attempts / minutes, 2) if g.attempts else 0.0
        g.peak_attempts_60s = peak_in_window([e.timestamp for e in attempt_ev], 60.0)

        # Falhas de autenticação de qualquer fonte, com o utilizador visado, para o spraying.
        failures = [(e.timestamp, e.user) for e in evs
                    if e.kind == "ssh_failed" or (e.kind == "http_auth_attempt" and e.user)]
        spray = spraying_windows(failures, th) if failures else {"failures": 0, "users": 0,
                                                                  "alternation": 0.0, "match": False}
        g.spray_failures, g.spray_users, g.spray_alternation = spray["failures"], spray["users"], spray["alternation"]

        # Indicadores (descrição do padrão; não é prova de ataque).
        if g.attempts >= th.brute_force_attempts and g.peak_attempts_60s >= th.brute_force_rate_min:
            g.indicators.append("ritmo_elevado_de_tentativas")
        if spray["match"]:
            g.indicators.append("padrao_password_spraying")
        if g.tool_user_agent:
            g.indicators.append("user_agent_de_ferramenta")
        if g.credentials_in_url:
            g.indicators.append("credenciais_expostas_no_url")
        if _success_after_failures(evs, th):
            g.indicators.append("sucesso_apos_falhas")
        if g.f2b_bans:
            g.indicators.append("endereco_bloqueado")
        if g.ids_alerts:
            g.indicators.append("alerta_ids")
        summaries.append(g)
    return summaries


def _success_after_failures(evs, th):
    """Há um SSH aceite precedido de pelo menos success_min_failures falhas do mesmo endereço,
    na janela deslizante? Um utilizador que se engana uma vez não é assinalado."""
    fails = [e.timestamp.timestamp() for e in evs if e.kind == "ssh_failed"]
    for e in evs:
        if e.kind != "ssh_accepted":
            continue
        t = e.timestamp.timestamp()
        recent = sum(1 for f in fails if t - th.spraying_window_s <= f <= t)
        if recent >= th.success_min_failures:
            return True
    return False


def scenario_totals(events):
    """Contagem de eventos por janela e tipo (base do gráfico comparativo)."""
    totals = defaultdict(Counter)
    for ev in events:
        totals[ev.scenario][ev.kind] += 1
    return {sc: dict(c) for sc, c in sorted(totals.items())}


# --------------------------------------------------------------------------- avaliação

EVALUATIONS = (
    # nome, indicador (None = qualquer indicador suspeito), classe positiva
    ("atividade_suspeita", None, lambda sc: sc.label == "ataque"),
    ("ritmo_elevado_de_tentativas", "ritmo_elevado_de_tentativas", lambda sc: sc.label == "ataque"),
    ("padrao_password_spraying", "padrao_password_spraying", lambda sc: sc.label == "ataque"
     and sc.technique == "spraying"),
)


def _ratio(a, b):
    return round(a / b, 3) if b else None


def confusion(pairs):
    """pairs: lista de (real, previsto) booleanos. Devolve VP, VN, FP, FN e métricas."""
    tp = sum(1 for r, p in pairs if r and p)
    tn = sum(1 for r, p in pairs if not r and not p)
    fp = sum(1 for r, p in pairs if not r and p)
    fn = sum(1 for r, p in pairs if r and not p)
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = (round(2 * precision * recall / (precision + recall), 3)
          if precision is not None and recall is not None and (precision + recall) else None)
    return {"n": len(pairs), "VP": tp, "VN": tn, "FP": fp, "FN": fn,
            "precisao": precision, "sensibilidade": recall, "f1": f1}


def evaluate(summaries, scenarios):
    """Compara os indicadores com os rótulos das janelas.

    Unidade: a janela rotulada. Um indicador conta como presente se algum grupo
    (endereço) dessa janela o tiver; uma janela sem eventos conta como negativa.
    Devolve (métricas por avaliação, detalhe por janela). Sem janelas rotuladas,
    devolve listas vazias.
    """
    labelled = [sc for sc in scenarios if sc.label]
    if not labelled:
        return [], []
    fired = defaultdict(set)
    for g in summaries:
        fired[g.scenario].update(g.indicators)
    details, metrics = [], []
    for sc in labelled:
        row = {"janela": sc.sid, "rotulo": sc.label, "tecnica": sc.technique,
               "indicadores": ";".join(sorted(fired[sc.sid]))}
        for name, ind, _ in EVALUATIONS:
            row[name] = int(bool(fired[sc.sid] & set(SUSPICIOUS)) if ind is None else ind in fired[sc.sid])
        details.append(row)
    for name, ind, positive in EVALUATIONS:
        pairs = [(positive(sc), bool(d[name])) for sc, d in zip(labelled, details)]
        m = confusion(pairs)
        m["avaliacao"] = name
        metrics.append(m)
    return metrics, details
