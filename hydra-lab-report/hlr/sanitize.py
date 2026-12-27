"""Proteção de informação sensível antes de exportar.

Os registos do laboratório podem conter palavras-passe no URL (formulário GET
da DVWA), tokens anti-CSRF, identificadores de sessão e cabeçalhos de
autenticação. Antes de qualquer exportação, estes valores são substituídos por
uma marca fixa. Os nomes de utilizador mantêm-se, porque são necessários para
a correlação entre contas.
"""

import re

MASK = "<anonimizado>"

# Parâmetros de URL cujo valor nunca deve sair da ferramenta.
_SENSITIVE_PARAMS = ("password", "passwd", "pass", "pwd", "user_token", "token", "session_token")

_PARAM_RE = re.compile(
    r"(?P<key>(?:[?&;]|^)(?:" + "|".join(_SENSITIVE_PARAMS) + r")=)(?P<value>[^&\s\"]*)",
    re.IGNORECASE,
)
_SESSION_RE = re.compile(r"(?P<key>PHPSESSID=)(?P<value>[A-Za-z0-9,\-]+)", re.IGNORECASE)
_AUTH_HEADER_RE = re.compile(r"(?P<key>Authorization:\s*(?:Basic|Bearer|Digest)\s+)(?P<value>\S+)",
                             re.IGNORECASE)
_JSON_SECRET_RE = re.compile(r'(?P<key>"(?:password|passwd|token|user_token)"\s*:\s*")(?P<value>[^"]*)',
                             re.IGNORECASE)


def mask_secrets(text):
    """Devolve o texto com palavras-passe, tokens, PHPSESSID e cabeçalhos de autenticação mascarados."""
    if not text:
        return text
    for rx in (_PARAM_RE, _SESSION_RE, _AUTH_HEADER_RE, _JSON_SECRET_RE):
        text = rx.sub(lambda m: m.group("key") + MASK, text)
    return text


def has_password_param(url):
    """Indica se um URL transporta uma palavra-passe (exposição nos registos)."""
    return bool(re.search(r"[?&]password=", url or "", re.IGNORECASE))
