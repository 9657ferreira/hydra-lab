"""Hydra Lab Report — análise defensiva de eventos de autenticação do laboratório.

A ferramenta só lê ficheiros locais (registos Apache, OpenSSH, Suricata e
fail2ban), correlaciona os eventos por cenário e por endereço de origem e
exporta os resultados em CSV, JSON e HTML. Não comunica com nenhum sistema
externo e não tem funcionalidades ofensivas.
"""

__version__ = "1.1.0"
