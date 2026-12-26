"""Proteção de informação sensível antes de exportar.

Os registos do laboratório podem conter palavras-passe no URL (formulário GET
da DVWA) e identificadores de sessão. Antes de qualquer exportação, estes
valores são substituídos por uma marca fixa.
"""

import re

MASK = "<anonimizado>"

# Parâmetros de URL cujo valor nunca deve sair da ferramenta.
_SENSITIVE_PARAMS = ("password", "passwd", "pass", "pwd", "user_token", "token")

_PARAM_RE = re.compile(
    r"(?P<key>(?:[?&;]|^)(?:" + "|".join(_SENSITIVE_PARAMS) + r")=)(?P<value>[^&\s\"]*)",
    re.IGNORECASE,
)
_SESSION_RE = re.compile(r"(?P<key>PHPSESSID=)(?P<value>[A-Za-z0-9,\-]+)", re.IGNORECASE)


def mask_secrets(text):
    """Devolve o texto com palavras-passe, tokens e PHPSESSID mascarados."""
    if not text:
        return text
    text = _PARAM_RE.sub(lambda m: m.group("key") + MASK, text)
    text = _SESSION_RE.sub(lambda m: m.group("key") + MASK, text)
    return text


def has_password_param(url):
    """Indica se um URL transporta uma palavra-passe (exposição nos registos)."""
    return bool(re.search(r"[?&]password=", url or "", re.IGNORECASE))
