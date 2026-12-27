"""Leitura e normalização dos registos do laboratório.

Cada função recebe um iterável de linhas e devolve uma lista de objetos Event.
As linhas que não correspondem a nenhum formato conhecido são contadas em
ParseStats e ignoradas, para que um ficheiro parcialmente corrompido não
interrompa a análise.

Normalização aplicada a todas as fontes:
- datas convertidas para UTC; os formatos sem fuso horário (fast.log do Suricata,
  fail2ban.log e auth.log no formato syslog clássico) são interpretados como UTC,
  que é o fuso dos contentores do laboratório;
- endereços IPv4 escritos como IPv6 (::ffff:172.30.0.1) convertidos para IPv4;
- texto livre (detail) mascarado antes de sair do parser;
- linhas muito longas truncadas, para limitar o efeito de registos corrompidos.
"""

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .sanitize import has_password_param, mask_secrets

_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}

MAX_LINE = 8192          # caracteres; o resto da linha é ignorado


@dataclass
class Event:
    """Um evento normalizado, independente da fonte."""
    timestamp: datetime
    source: str          # apache | openssh | suricata | fail2ban
    kind: str            # ver KINDS
    src_ip: str
    user: str = ""
    detail: str = ""     # já mascarado
    sid: int = 0         # Suricata
    status: int = 0      # Apache: código HTTP
    invalid_user: bool = False   # OpenSSH: falha para um utilizador inexistente
    repeated: bool = False       # OpenSSH: evento reconstruído de "message repeated N times"
    scenario: str = ""   # preenchido em analysis.assign_scenarios

    def as_row(self):
        return {
            "timestamp": self.timestamp.isoformat(),
            "scenario": self.scenario,
            "source": self.source,
            "kind": self.kind,
            "src_ip": self.src_ip,
            "user": self.user,
            "sid": self.sid or "",
            "status": self.status or "",
            "invalid_user": int(self.invalid_user),
            "repeated": int(self.repeated),
            "detail": self.detail,
        }


KINDS = (
    "http_request",        # pedido ao formulário sem credenciais (obtenção de cookies, redirecionamentos)
    "http_auth_attempt",   # pedido ao formulário com password= (resultado desconhecido no access.log)
    "ssh_failed",          # Failed password (inclui utilizadores inexistentes, com invalid_user=True)
    "ssh_invalid_user",    # linha "Invalid user": descreve a mesma tentativa, não é uma tentativa nova
    "ssh_accepted",        # Accepted password / publickey
    "ids_alert",           # alerta Suricata
    "f2b_found",           # falha detetada pelo fail2ban
    "f2b_ban",             # endereço bloqueado
    "f2b_unban",           # endereço desbloqueado
)


@dataclass
class ParseStats:
    parsed: int = 0
    skipped: int = 0
    duplicates: int = 0
    errors: list = field(default_factory=list)

    def skip(self, lineno, reason):
        self.skipped += 1
        if len(self.errors) < 20:      # limita o tamanho do relatório
            self.errors.append("linha %d: %s" % (lineno, reason))


def normalize_ip(value):
    """Normaliza um endereço: IPv4 mapeado em IPv6 passa a IPv4; retira parênteses retos."""
    ip = (value or "").strip().strip("[]")
    if ip.lower().startswith("::ffff:") and "." in ip:
        ip = ip[7:]
    return ip


def _clip(line):
    return line[:MAX_LINE]


def merge_overlapping(files):
    """Junta as linhas de vários ficheiros da mesma fonte.

    Uma linha idêntica a outra de um ficheiro anterior é tratada como cópia
    (por exemplo, o mesmo auth.log recolhido duas vezes) e não é repetida.
    Linhas repetidas dentro do mesmo ficheiro mantêm-se: são eventos
    independentes (por exemplo, dois pedidos iguais no mesmo segundo).
    Devolve (linhas, número de cópias descartadas).
    """
    seen, out, dropped = set(), [], 0
    for lines in files:
        current = []
        for line in lines:
            key = line.rstrip("\r\n")
            if key and key in seen:
                dropped += 1
                continue
            current.append(line)
        seen.update(l.rstrip("\r\n") for l in current if l.strip())
        out.extend(current)
    return out, dropped


# --------------------------------------------------------------------------- Apache

_APACHE_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<url>\S+) [^"]*" '
    r'(?P<status>\d{3}) \S+(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')


def _apache_time(value):
    # 26/Dec/2026:15:45:37 +0000 (o mês é sempre em inglês, independentemente do locale)
    day, mon, rest = value.split("/", 2)
    year, hh, mm, ss_tz = rest.split(":", 3)
    ss, tz = ss_tz.split(" ")
    sign = 1 if tz[0] == "+" else -1
    offset = sign * (int(tz[1:3]) * 60 + int(tz[3:5]))
    dt = datetime(int(year), _MONTHS[mon], int(day), int(hh), int(mm), int(ss),
                  tzinfo=timezone(timedelta(minutes=offset)))
    return dt.astimezone(timezone.utc)


def parse_apache(lines, path_filter="/vulnerabilities/brute/", stats=None):
    """Lê um access.log no formato combined do Apache.

    Só são considerados os pedidos ao caminho do formulário (path_filter).
    O formato só tem resolução ao segundo.
    """
    stats = stats if stats is not None else ParseStats()
    events = []
    for n, line in enumerate(lines, 1):
        line = _clip(line.rstrip("\r\n"))
        if not line.strip():
            continue
        m = _APACHE_RE.match(line)
        if not m:
            stats.skip(n, "formato Apache desconhecido")
            continue
        url = m.group("url")
        if path_filter and path_filter not in url:
            continue
        try:
            ts = _apache_time(m.group("ts"))
        except (ValueError, KeyError, IndexError):
            stats.skip(n, "data inválida")
            continue
        kind = "http_auth_attempt" if has_password_param(url) else "http_request"
        user_m = re.search(r"[?&]username=([^&\s]*)", url)
        detail = "%s %s %s UA=%s" % (m.group("method"), mask_secrets(url), m.group("status"),
                                     mask_secrets(m.group("ua") or "-"))
        events.append(Event(ts, "apache", kind, normalize_ip(m.group("ip")),
                            user=user_m.group(1) if user_m else "", detail=detail,
                            status=int(m.group("status"))))
        stats.parsed += 1
    return events


# --------------------------------------------------------------------------- OpenSSH

_SSH_PATTERNS = (
    ("ssh_failed", re.compile(r"Failed (?:password|publickey) for (?P<inv>invalid user )?(?P<user>\S+) "
                              r"from (?P<ip>\S+)")),
    ("ssh_invalid_user", re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>\S+)")),
    ("ssh_accepted", re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+)")),
)
_REPEATED = re.compile(r"message repeated (?P<n>\d+) times: \[\s*(?P<msg>.*?)\s*\]\s*$")
_ISO_PREFIX = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\S+)\s")
_SYSLOG_PREFIX = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2})\s")


def _ssh_time(line, year):
    m = _ISO_PREFIX.match(line)
    if m:
        dt = datetime.fromisoformat(m.group("ts"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    m = _SYSLOG_PREFIX.match(line)
    if m:
        hh, mm, ss = (int(x) for x in m.group("time").split(":"))
        return datetime(year, _MONTHS[m.group("mon")], int(m.group("day")), hh, mm, ss, tzinfo=timezone.utc)
    raise ValueError("sem data")


def parse_auth(lines, year=None, stats=None):
    """Lê um auth.log (formato ISO 8601 do rsyslog ou syslog clássico).

    O formato clássico não inclui o ano; usa-se o parâmetro year.
    "message repeated N times: [ ... ]" dá origem a N eventos independentes
    (marcados com repeated=True, exceto o primeiro).
    """
    stats = stats if stats is not None else ParseStats()
    year = year or datetime.now(timezone.utc).year
    events = []
    for n, line in enumerate(lines, 1):
        line = _clip(line)
        if "sshd" not in line:
            continue
        times, body = 1, line
        rep = _REPEATED.search(line)
        if rep:
            times, body = int(rep.group("n")), rep.group("msg")
        for kind, rx in _SSH_PATTERNS:
            m = rx.search(body)
            if not m:
                continue
            # "Failed password for invalid user X" também contém "invalid user":
            # o primeiro padrão que corresponde é o que conta.
            try:
                ts = _ssh_time(line, year)
            except (ValueError, KeyError):
                stats.skip(n, "data inválida")
                break
            for k in range(times):
                events.append(Event(ts, "openssh", kind, normalize_ip(m.group("ip")), user=m.group("user"),
                                    detail=mask_secrets(line.strip()[-160:]),
                                    invalid_user=(kind == "ssh_failed" and bool(m.group("inv"))),
                                    repeated=k > 0))
                stats.parsed += 1
            break
    return events


# --------------------------------------------------------------------------- Suricata

_FAST_RE = re.compile(
    r"^(?P<ts>\d{2}/\d{2}/\d{4}-\d{2}:\d{2}:\d{2}\.\d+)\s+\[\*\*\]\s+\[\d+:(?P<sid>\d+):\d+\]\s+"
    r"(?P<msg>.*?)\s+\[\*\*\].*?\{(?P<proto>\w+)\}\s+(?P<src>[\d.:a-fA-F]+?):(?P<sport>\d+)\s+->\s+"
    r"(?P<dst>[\d.:a-fA-F]+?):(?P<dport>\d+)")


def parse_suricata_fast(lines, stats=None):
    """Lê o fast.log do Suricata."""
    stats = stats if stats is not None else ParseStats()
    events = []
    for n, line in enumerate(lines, 1):
        line = _clip(line)
        if not line.strip():
            continue
        m = _FAST_RE.match(line.strip())
        if not m:
            stats.skip(n, "formato fast.log desconhecido")
            continue
        try:
            ts = datetime.strptime(m.group("ts"), "%m/%d/%Y-%H:%M:%S.%f").replace(tzinfo=timezone.utc)
        except ValueError:
            stats.skip(n, "data inválida")
            continue
        events.append(Event(ts, "suricata", "ids_alert", normalize_ip(m.group("src")), sid=int(m.group("sid")),
                            detail="%s -> %s:%s" % (m.group("msg"), m.group("dst"), m.group("dport"))))
        stats.parsed += 1
    return events


def parse_suricata_eve(lines, stats=None):
    """Lê o eve.json do Suricata (uma linha JSON por evento); só os alertas."""
    stats = stats if stats is not None else ParseStats()
    events = []
    for n, line in enumerate(lines, 1):
        line = _clip(line)
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            stats.skip(n, "JSON inválido")
            continue
        if not isinstance(obj, dict) or obj.get("event_type") != "alert":
            continue
        try:
            ts = datetime.strptime(obj["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z").astimezone(timezone.utc)
            alert = obj["alert"]
            events.append(Event(ts, "suricata", "ids_alert", normalize_ip(obj["src_ip"]),
                                sid=int(alert["signature_id"]),
                                detail="%s -> %s:%s" % (alert.get("signature", ""), obj.get("dest_ip", ""),
                                                        obj.get("dest_port", ""))))
            stats.parsed += 1
        except (KeyError, ValueError, TypeError):
            stats.skip(n, "alerta incompleto")
    return events


# --------------------------------------------------------------------------- fail2ban

_F2B_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),(?P<ms>\d+)\s+fail2ban\.\w+\s+\[\d+\]:\s+\w+\s+"
    r"\[(?P<jail>[^\]]+)\]\s+(?P<action>Found|Ban|Unban|Restore Ban)\s+(?P<ip>\S+)")


def parse_fail2ban(lines, stats=None):
    """Lê o fail2ban.log (eventos Found, Ban e Unban), com os milissegundos."""
    stats = stats if stats is not None else ParseStats()
    kinds = {"Found": "f2b_found", "Ban": "f2b_ban", "Restore Ban": "f2b_ban", "Unban": "f2b_unban"}
    events = []
    for n, line in enumerate(lines, 1):
        m = _F2B_RE.match(_clip(line).strip())
        if not m:
            continue        # o fail2ban.log tem muitas linhas sem interesse para a análise
        try:
            ts = datetime.strptime(m.group("ts"), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            stats.skip(n, "data inválida")
            continue
        ts += timedelta(milliseconds=int(m.group("ms")[:3]))
        events.append(Event(ts, "fail2ban", kinds[m.group("action")], normalize_ip(m.group("ip")),
                            detail="jail=%s" % m.group("jail")))
        stats.parsed += 1
    return events
