"""Correlação de eventos e indicadores de deteção.

Os eventos são atribuídos a cenários por janelas temporais (ficheiro JSON) e
agrupados por cenário e endereço de origem. Para cada grupo calculam-se
contagens, ritmo e indicadores. Os indicadores descrevem padrões observados nos
registos; não confirmam por si só que houve um ataque, e os limiares são
configuráveis.
"""

import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

# User-Agents por omissão de ferramentas conhecidas (fáceis de alterar pelo atacante).
TOOL_USER_AGENTS = ("hydra", "medusa", "patator", "ncrack", "burp")


@dataclass
class Thresholds:
    brute_force_attempts: int = 10   # tentativas do mesmo endereço no cenário
    brute_force_rate_min: float = 10.0  # tentativas por minuto
    spraying_users: int = 3          # utilizadores distintos visados pelo mesmo endereço
    spraying_max_per_user: int = 3   # falhas por utilizador (poucas, típico do spraying)


@dataclass
class Scenario:
    sid: str
    start: datetime
    end: datetime
    description: str = ""

    def contains(self, ts):
        return self.start <= ts <= self.end


def _parse_dt(value):
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def load_scenarios(path):
    """Lê o ficheiro de cenários: {"scenarios": [{"id", "start", "end", "description"}]}."""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    scenarios = []
    for item in data.get("scenarios", []):
        try:
            sc = Scenario(item["id"], _parse_dt(item["start"]), _parse_dt(item["end"]),
                          item.get("description", ""))
        except (KeyError, ValueError) as exc:
            raise ValueError("cenário inválido %r: %s" % (item, exc)) from exc
        if sc.end < sc.start:
            raise ValueError("cenário %s termina antes de começar" % sc.sid)
        scenarios.append(sc)
    return scenarios


def assign_scenarios(events, scenarios):
    """Preenche Event.scenario; eventos fora de todas as janelas ficam em 'sem-cenario'."""
    for ev in events:
        ev.scenario = "sem-cenario"
        for sc in scenarios:
            if sc.contains(ev.timestamp):
                ev.scenario = sc.sid
                break
    return events


@dataclass
class GroupSummary:
    scenario: str
    src_ip: str
    first_seen: str = ""
    last_seen: str = ""
    duration_s: float = 0.0
    http_requests: int = 0
    http_auth_attempts: int = 0
    credentials_in_url: int = 0
    ssh_failed: int = 0
    ssh_invalid_user: int = 0
    ssh_accepted: int = 0
    distinct_users: int = 0
    ids_alerts: dict = field(default_factory=dict)
    f2b_found: int = 0
    f2b_bans: int = 0
    banned_at: str = ""
    tool_user_agent: bool = False
    attempts_per_min: float = 0.0
    indicators: list = field(default_factory=list)

    def as_row(self):
        row = dict(self.__dict__)
        row["ids_alerts"] = ";".join("%s:%d" % (k, v) for k, v in sorted(self.ids_alerts.items()))
        row["indicators"] = ";".join(self.indicators)
        return row


def summarise(events, thresholds=None):
    """Agrupa por (cenário, endereço) e calcula indicadores."""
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
        g.credentials_in_url = kinds["http_auth_attempt"]     # pedidos GET com password= no URL
        g.ssh_failed = kinds["ssh_failed"]
        g.ssh_invalid_user = kinds["ssh_invalid_user"]
        g.ssh_accepted = kinds["ssh_accepted"]
        g.f2b_found = kinds["f2b_found"]
        g.f2b_bans = kinds["f2b_ban"]
        bans = [e for e in evs if e.kind == "f2b_ban"]
        g.banned_at = bans[0].timestamp.isoformat() if bans else ""
        g.ids_alerts = dict(Counter(str(e.sid) for e in evs if e.kind == "ids_alert"))
        g.tool_user_agent = any(ua in e.detail.lower() for e in evs if e.source == "apache"
                                for ua in TOOL_USER_AGENTS)
        ssh_fail_users = Counter(e.user for e in evs if e.kind == "ssh_failed")
        g.distinct_users = len(ssh_fail_users)

        attempts = g.http_auth_attempts + g.ssh_failed + g.ssh_accepted
        minutes = max(g.duration_s / 60.0, 1 / 60.0)     # evita divisão por zero
        g.attempts_per_min = round(attempts / minutes, 2) if attempts else 0.0

        # Indicadores (descrição do padrão; não é prova de ataque).
        if attempts >= th.brute_force_attempts and g.attempts_per_min >= th.brute_force_rate_min:
            g.indicators.append("ritmo_elevado_de_tentativas")
        if (g.distinct_users >= th.spraying_users and ssh_fail_users
                and max(ssh_fail_users.values()) <= th.spraying_max_per_user):
            g.indicators.append("padrao_password_spraying")
        if g.tool_user_agent:
            g.indicators.append("user_agent_de_ferramenta")
        if g.credentials_in_url:
            g.indicators.append("credenciais_expostas_no_url")
        if g.ssh_accepted and (g.ssh_failed or g.ssh_invalid_user):
            g.indicators.append("sucesso_apos_falhas")
        if g.f2b_bans:
            g.indicators.append("endereco_bloqueado")
        if g.ids_alerts:
            g.indicators.append("alerta_ids")
        summaries.append(g)
    return summaries


def scenario_totals(events):
    """Contagem de eventos por cenário e tipo (base do gráfico comparativo)."""
    totals = defaultdict(Counter)
    for ev in events:
        totals[ev.scenario][ev.kind] += 1
    return {sc: dict(c) for sc, c in sorted(totals.items())}
