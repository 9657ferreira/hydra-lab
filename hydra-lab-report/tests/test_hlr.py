"""Testes automáticos do Hydra Lab Report (só biblioteca padrão).

Executar a partir da pasta hydra-lab-report:  python3 -m unittest -v
"""

import csv
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone

from hlr.analysis import Thresholds, assign_scenarios, load_scenarios, scenario_totals, summarise
from hlr.cli import main
from hlr.parsers import (ParseStats, parse_apache, parse_auth, parse_fail2ban, parse_suricata_eve,
                         parse_suricata_fast)
from hlr.sanitize import MASK, has_password_param, mask_secrets

HERE = os.path.dirname(os.path.abspath(__file__))
EXEMPLOS = os.path.join(HERE, "..", "exemplos")


def lines(name):
    with open(os.path.join(EXEMPLOS, name), encoding="utf-8") as fh:
        return fh.readlines()


class TestSanitize(unittest.TestCase):
    def test_mascara_palavra_passe_e_sessao(self):
        txt = "GET /x/?username=admin&password=segredo&Login=Login Cookie: PHPSESSID=abc123def; security=low"
        out = mask_secrets(txt)
        self.assertNotIn("segredo", out)
        self.assertNotIn("abc123def", out)
        self.assertIn("password=" + MASK, out)
        self.assertIn("username=admin", out)       # o utilizador é necessário para a análise

    def test_deteta_parametro_password(self):
        self.assertTrue(has_password_param("/a/?username=x&password=y"))
        self.assertFalse(has_password_param("/a/"))


class TestParsers(unittest.TestCase):
    def test_apache(self):
        st = ParseStats()
        evs = parse_apache(lines("access.log"), stats=st)
        attempts = [e for e in evs if e.kind == "http_auth_attempt"]
        self.assertEqual(len(attempts), 13)                     # 12 do atacante + 1 legítima
        self.assertEqual(len([e for e in evs if e.kind == "http_request"]), 12)
        self.assertEqual(st.skipped, 1)                         # a linha corrompida
        self.assertTrue(all("exemplo" not in e.detail for e in evs))   # palavras-passe mascaradas
        self.assertEqual(attempts[0].timestamp, datetime(2030, 1, 1, 10, 0, 0, tzinfo=timezone.utc))
        self.assertEqual(attempts[0].user, "admin")

    def test_auth(self):
        evs = parse_auth(lines("auth.log"))
        kinds = [e.kind for e in evs]
        self.assertEqual(kinds.count("ssh_failed"), 10)         # 4 utilizadores x 2 + "invalid user admin" x 2
        self.assertEqual(kinds.count("ssh_invalid_user"), 2)
        self.assertEqual(kinds.count("ssh_accepted"), 1)
        self.assertEqual({e.src_ip for e in evs}, {"198.51.100.9"})

    def test_auth_syslog_classico(self):
        evs = parse_auth(["Jan  1 10:00:00 h sshd[1]: Failed password for ana from 198.51.100.1 port 1 ssh2\n"],
                         year=2030)
        self.assertEqual(evs[0].timestamp, datetime(2030, 1, 1, 10, 0, tzinfo=timezone.utc))

    def test_suricata(self):
        fast = parse_suricata_fast(lines("fast.log"))
        self.assertEqual(sorted({e.sid for e in fast}), [9000001, 9000002])
        st = ParseStats()
        eve = parse_suricata_eve(lines("eve.json"), stats=st)
        self.assertEqual(len(eve), 1)                           # o evento "flow" é ignorado
        self.assertEqual(eve[0].sid, 9000003)
        self.assertEqual(st.skipped, 1)                         # a linha JSON inválida

    def test_fail2ban(self):
        kinds = [e.kind for e in parse_fail2ban(lines("fail2ban.log"))]
        self.assertEqual(kinds, ["f2b_found", "f2b_ban", "f2b_unban"])


class TestAnalysis(unittest.TestCase):
    def setUp(self):
        self.events = (parse_apache(lines("access.log")) + parse_auth(lines("auth.log"))
                       + parse_suricata_fast(lines("fast.log")) + parse_suricata_eve(lines("eve.json"))
                       + parse_fail2ban(lines("fail2ban.log")))
        assign_scenarios(self.events, load_scenarios(os.path.join(EXEMPLOS, "cenarios.json")))
        self.groups = {(g.scenario, g.src_ip): g for g in summarise(self.events, Thresholds())}

    def test_http_brute_force(self):
        g = self.groups[("EX-HTTP", "198.51.100.7")]
        self.assertEqual(g.http_auth_attempts, 12)
        self.assertIn("ritmo_elevado_de_tentativas", g.indicators)
        self.assertIn("user_agent_de_ferramenta", g.indicators)
        self.assertIn("credenciais_expostas_no_url", g.indicators)
        self.assertEqual(g.ids_alerts, {"9000001": 3, "9000002": 1})

    def test_utilizador_legitimo_sem_ritmo(self):
        g = self.groups[("EX-HTTP", "203.0.113.20")]
        self.assertNotIn("ritmo_elevado_de_tentativas", g.indicators)
        self.assertNotIn("user_agent_de_ferramenta", g.indicators)

    def test_spraying_e_bloqueio(self):
        g = self.groups[("EX-SSH", "198.51.100.9")]
        self.assertEqual(g.distinct_users, 5)
        self.assertIn("padrao_password_spraying", g.indicators)
        self.assertIn("sucesso_apos_falhas", g.indicators)
        self.assertIn("endereco_bloqueado", g.indicators)
        self.assertEqual(g.ids_alerts, {"9000003": 1})

    def test_spraying_depende_do_limiar(self):
        # No exemplo há 2 falhas por utilizador: com limite 1 o padrão já não é assinalado.
        groups = {(g.scenario, g.src_ip): g
                  for g in summarise(self.events, Thresholds(spraying_max_per_user=1))}
        self.assertNotIn("padrao_password_spraying", groups[("EX-SSH", "198.51.100.9")].indicators)

    def test_totais(self):
        totals = scenario_totals(self.events)
        self.assertEqual(totals["EX-SSH"]["f2b_ban"], 1)
        self.assertNotIn("sem-cenario", totals)

    def test_cenario_invalido(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
            json.dump({"scenarios": [{"id": "X", "start": "2030-01-02T00:00:00+00:00",
                                      "end": "2030-01-01T00:00:00+00:00"}]}, fh)
        try:
            with self.assertRaises(ValueError):
                load_scenarios(fh.name)
        finally:
            os.unlink(fh.name)


class TestCli(unittest.TestCase):
    def test_execucao_completa(self):
        with tempfile.TemporaryDirectory() as out:
            rc = main(["--apache", os.path.join(EXEMPLOS, "access.log"),
                       "--auth", os.path.join(EXEMPLOS, "auth.log"),
                       "--suricata-fast", os.path.join(EXEMPLOS, "fast.log"),
                       "--suricata-eve", os.path.join(EXEMPLOS, "eve.json"),
                       "--fail2ban", os.path.join(EXEMPLOS, "fail2ban.log"),
                       "--scenarios", os.path.join(EXEMPLOS, "cenarios.json"), "-o", out])
            self.assertEqual(rc, 0)
            for name in ("eventos.csv", "resumo.csv", "relatorio.json", "relatorio.html", "grafico.svg"):
                self.assertTrue(os.path.isfile(os.path.join(out, name)), name)
            with open(os.path.join(out, "relatorio.json"), encoding="utf-8") as fh:
                doc = json.load(fh)
            self.assertEqual(doc["tool"], "Hydra Lab Report")
            with open(os.path.join(out, "eventos.csv"), encoding="utf-8") as fh:
                content = fh.read()
            self.assertNotIn("password=exemplo", content)        # nada sensível nos ficheiros exportados
            with open(os.path.join(out, "eventos.csv"), encoding="utf-8") as fh:
                self.assertGreater(len(list(csv.DictReader(fh))), 30)

    def test_sem_ficheiros(self):
        self.assertEqual(main([]), 2)

    def test_ficheiro_inexistente(self):
        self.assertEqual(main(["--apache", "/nao/existe.log"]), 2)


if __name__ == "__main__":
    unittest.main()
