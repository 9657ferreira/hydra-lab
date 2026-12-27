"""Testes automáticos do Hydra Lab Report (só biblioteca padrão).

Executar a partir da pasta hydra-lab-report:  python3 -m unittest -v

Os dados são fictícios: endereços de documentação (RFC 5737) e o ano 2030.
"""

import csv
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

import janelas
from hlr.analysis import (Scenario, Thresholds, assign_scenarios, confusion, evaluate, load_scenarios,
                          peak_in_window, scenario_totals, summarise)
from hlr.cli import main
from hlr.parsers import (Event, ParseStats, merge_overlapping, normalize_ip, parse_apache, parse_auth,
                         parse_fail2ban, parse_suricata_eve, parse_suricata_fast)
from hlr.sanitize import MASK, has_password_param, mask_secrets

HERE = os.path.dirname(os.path.abspath(__file__))
EXEMPLOS = os.path.join(HERE, "..", "exemplos")
T0 = datetime(2030, 1, 2, 10, 0, 0, tzinfo=timezone.utc)
USERS = ["ana", "bruno", "carla", "diogo", "admin", "root"]


def lines(name):
    with open(os.path.join(EXEMPLOS, name), encoding="utf-8") as fh:
        return fh.readlines()


def ev(t, kind, user="", ip="198.51.100.50", source="openssh"):
    return Event(T0 + timedelta(seconds=t), source, kind, ip, user=user)


def spraying_c4a(start=0.0, step=3.0, ip="198.51.100.50"):
    """Reproduz a ordem do C4a (-u): 5 palavras-passe x 6 utilizadores; a carla acerta na 9.ª tentativa
    e as palavras-passe que lhe faltavam deixam de ser testadas (27 tentativas)."""
    out, t = [], start
    for p in range(5):
        for u in USERS:
            if u == "carla" and p > 1:
                continue
            out.append(ev(t, "ssh_accepted" if (u == "carla" and p == 1) else "ssh_failed", u, ip))
            t += step
    return out


def summary_of(events, th=None, sid="J"):
    for e in events:
        e.scenario = sid
    return summarise(events, th or Thresholds())[0]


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

    def test_mascara_token_cabecalho_e_json(self):
        out = mask_secrets('user_token=abc999 Authorization: Basic dXNlcjpwYXNz {"password": "x1"}')
        for segredo in ("abc999", "dXNlcjpwYXNz", '"x1"'):
            self.assertNotIn(segredo, out)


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
        self.assertEqual(attempts[0].status, 200)

    def test_auth(self):
        evs = parse_auth(lines("auth.log"))
        kinds = [e.kind for e in evs]
        self.assertEqual(kinds.count("ssh_failed"), 10)         # 4 utilizadores x 2 + "invalid user admin" x 2
        self.assertEqual(kinds.count("ssh_invalid_user"), 2)
        self.assertEqual(kinds.count("ssh_accepted"), 1)
        self.assertEqual({e.src_ip for e in evs}, {"198.51.100.9"})
        self.assertEqual(sum(1 for e in evs if e.invalid_user), 2)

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
        evs = parse_fail2ban(lines("fail2ban.log"))
        self.assertEqual([e.kind for e in evs], ["f2b_found", "f2b_ban", "f2b_unban"])
        self.assertEqual(evs[1].timestamp.microsecond, 200000)  # milissegundos preservados

    def test_normaliza_ipv4_mapeado_em_ipv6(self):
        self.assertEqual(normalize_ip("::ffff:172.30.0.1"), "172.30.0.1")
        evs = parse_apache(['::ffff:198.51.100.3 - - [01/Jan/2030:10:00:00 +0000] '
                            '"GET /vulnerabilities/brute/?username=a&password=x HTTP/1.1" 302 1 "-" "UA"\n'])
        self.assertEqual((evs[0].src_ip, evs[0].status), ("198.51.100.3", 302))

    def test_formatos_invalidos_nao_interrompem(self):
        st = ParseStats()
        self.assertEqual(parse_suricata_fast(["lixo\n", "\n"], stats=st), [])
        self.assertEqual(st.skipped, 1)
        st = ParseStats()
        self.assertEqual(parse_auth(["sem-data h sshd[1]: Failed password for ana from 198.51.100.1 port 1\n"],
                                    stats=st), [])
        self.assertEqual(st.skipped, 1)
        st = ParseStats()
        parse_apache(['198.51.100.1 - - [01/Foo/2030:10:00:00 +0000] "GET /vulnerabilities/brute/ HTTP/1.1" '
                      '200 1 "-" "UA"\n'], stats=st)
        self.assertEqual(st.skipped, 1)
        self.assertEqual(parse_suricata_eve(["[1, 2]\n"]), [])   # JSON válido, mas não é um evento

    def test_message_repeated_gera_eventos_independentes(self):
        evs = parse_auth(["2030-01-02T10:00:00.000000+00:00 h sshd[5]: message repeated 3 times: "
                          "[ Failed password for ana from 198.51.100.5 port 22 ssh2]\n"])
        self.assertEqual([e.repeated for e in evs], [False, True, True])
        self.assertTrue(all(e.kind == "ssh_failed" and e.user == "ana" for e in evs))

    def test_ficheiros_sobrepostos(self):
        merged, dropped = merge_overlapping([["a\n", "b\n", "b\n"], ["b\n", "c\n"]])
        self.assertEqual(merged, ["a\n", "b\n", "b\n", "c\n"])   # repetição no mesmo ficheiro mantém-se
        self.assertEqual(dropped, 1)                             # cópia noutro ficheiro descartada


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
        self.assertEqual(sum(g.http_status.values()), 12)
        self.assertIn("ritmo_elevado_de_tentativas", g.indicators)
        self.assertIn("user_agent_de_ferramenta", g.indicators)
        self.assertIn("credenciais_expostas_no_url", g.indicators)
        self.assertNotIn("padrao_password_spraying", g.indicators)   # um só utilizador
        self.assertEqual(g.ids_alerts, {"9000001": 3, "9000002": 1})

    def test_utilizador_legitimo_sem_ritmo(self):
        g = self.groups[("EX-HTTP", "203.0.113.20")]
        self.assertNotIn("ritmo_elevado_de_tentativas", g.indicators)
        self.assertNotIn("user_agent_de_ferramenta", g.indicators)

    def test_spraying_e_bloqueio(self):
        g = self.groups[("EX-SSH", "198.51.100.9")]
        self.assertEqual(g.distinct_users, 5)
        self.assertEqual(g.attempts, 11)            # 10 falhas + 1 sucesso; "Invalid user" não conta
        self.assertIn("padrao_password_spraying", g.indicators)
        self.assertIn("sucesso_apos_falhas", g.indicators)
        self.assertIn("endereco_bloqueado", g.indicators)
        self.assertEqual(g.ids_alerts, {"9000003": 1})

    def test_spraying_depende_do_limiar(self):
        groups = {(g.scenario, g.src_ip): g for g in summarise(self.events, Thresholds(spraying_users=6))}
        self.assertNotIn("padrao_password_spraying", groups[("EX-SSH", "198.51.100.9")].indicators)

    def test_totais(self):
        totals = scenario_totals(self.events)
        self.assertEqual(totals["EX-SSH"]["f2b_ban"], 1)
        self.assertNotIn("sem-cenario", totals)

    def test_cenario_invalido(self):
        for item in ({"id": "X", "start": "2030-01-02T00:00:00+00:00", "end": "2030-01-01T00:00:00+00:00"},
                     {"id": "Y", "start": "2030-01-01T00:00:00+00:00", "end": "2030-01-02T00:00:00+00:00",
                      "label": "talvez"}):
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
                json.dump({"scenarios": [item]}, fh)
            try:
                with self.assertRaises(ValueError):
                    load_scenarios(fh.name)
            finally:
                os.unlink(fh.name)


class TestJanelasDeslizantes(unittest.TestCase):
    def test_spraying_c4a_com_cinco_falhas_por_conta(self):
        # A regra antiga (no máximo 3 falhas por conta) não assinalava este padrão.
        g = summary_of(spraying_c4a())
        self.assertEqual(g.attempts, 27)
        self.assertEqual(g.distinct_users, 6)
        self.assertGreaterEqual(g.spray_alternation, 0.9)
        for ind in ("padrao_password_spraying", "ritmo_elevado_de_tentativas", "sucesso_apos_falhas"):
            self.assertIn(ind, g.indicators)

    def test_forca_bruta_numa_conta_nao_e_spraying(self):
        g = summary_of([ev(t, "ssh_failed", "ana") for t in range(30)])
        self.assertIn("ritmo_elevado_de_tentativas", g.indicators)
        self.assertNotIn("padrao_password_spraying", g.indicators)
        self.assertEqual(g.spray_alternation, 0.0)

    def test_spraying_lento_fica_fora_da_janela(self):
        g = summary_of(spraying_c4a(step=300.0))      # uma tentativa a cada 5 minutos
        self.assertNotIn("padrao_password_spraying", g.indicators)
        self.assertNotIn("ritmo_elevado_de_tentativas", g.indicators)
        self.assertTrue(summary_of(spraying_c4a(step=300.0), Thresholds(spraying_window_s=3600)).indicators)

    def test_legitimo_engano_e_sucesso(self):
        g = summary_of([ev(0, "ssh_failed", "ana"), ev(20, "ssh_accepted", "ana")])
        self.assertEqual(g.indicators, [])

    def test_invalid_user_nao_duplica_tentativa(self):
        evs = parse_auth(["2030-01-02T10:00:00.000000+00:00 h sshd[7]: Invalid user admin from 198.51.100.6 port 9\n",
                          "2030-01-02T10:00:01.000000+00:00 h sshd[7]: Failed password for invalid user admin "
                          "from 198.51.100.6 port 9 ssh2\n"])
        g = summary_of(evs)
        self.assertEqual((g.attempts, g.ssh_failed, g.ssh_failed_invalid_user, g.ssh_invalid_user_lines),
                         (1, 1, 1, 1))

    def test_pico_em_60_segundos(self):
        times = [T0 + timedelta(seconds=s) for s in (0, 10, 20, 70, 75, 200)]
        self.assertEqual(peak_in_window(times, 60), 3)

    def test_atribuicao_com_margem_e_janelas_adjacentes(self):
        a = Scenario("A", T0, T0 + timedelta(seconds=4))
        b = Scenario("B", T0 + timedelta(seconds=4), T0 + timedelta(seconds=8))
        evs = [ev(4, "ssh_failed"), ev(8.5, "ssh_failed"), ev(-0.5, "ssh_failed"), ev(10, "ssh_failed")]
        assign_scenarios(evs, [a, b], margin=1.0)
        self.assertEqual([e.scenario for e in evs], ["B", "B", "A", "sem-cenario"])


class TestAvaliacao(unittest.TestCase):
    def test_matriz_de_confusao(self):
        m = confusion([(True, True), (True, False), (False, False), (False, True), (True, True)])
        self.assertEqual((m["VP"], m["VN"], m["FP"], m["FN"]), (2, 1, 1, 1))
        self.assertEqual((m["precisao"], m["sensibilidade"], m["f1"]), (0.667, 0.667, 0.667))

    def test_sem_positivos_nao_divide_por_zero(self):
        m = confusion([(False, False)])
        self.assertEqual((m["precisao"], m["sensibilidade"], m["f1"]), (None, None, None))

    def test_avaliacao_com_controlos_legitimos(self):
        def win(sid, a, b, label, tech=""):
            return Scenario(sid, T0 + timedelta(seconds=a), T0 + timedelta(seconds=b), "", label, tech)
        scenarios = [win("spray", 0, 100, "ataque", "spraying"), win("bruta", 1000, 1040, "ataque", "brute_force"),
                     win("legit-ssh", 2000, 2030, "legitimo"), win("legit-vazio", 3000, 3100, "legitimo")]
        events = (spraying_c4a() + [ev(1000 + t, "ssh_failed", "ana") for t in range(30)]
                  + [ev(2000, "ssh_failed", "ana", "203.0.113.30"), ev(2020, "ssh_accepted", "ana", "203.0.113.30")])
        assign_scenarios(events, scenarios, margin=1.0)
        metrics, details = evaluate(summarise(events, Thresholds()), scenarios)
        by = {m["avaliacao"]: m for m in metrics}
        self.assertEqual(len(details), 4)
        self.assertEqual((by["padrao_password_spraying"]["VP"], by["padrao_password_spraying"]["VN"],
                          by["padrao_password_spraying"]["FP"], by["padrao_password_spraying"]["FN"]), (1, 3, 0, 0))
        self.assertEqual((by["atividade_suspeita"]["VP"], by["atividade_suspeita"]["VN"]), (2, 2))
        self.assertEqual(by["atividade_suspeita"]["f1"], 1.0)


class TestJanelasPy(unittest.TestCase):
    def test_rotulos_e_frações_de_segundo(self):
        rows = [{"ensaio": "c3", "execucao": "1", "inicio": "2026-12-26T18:13:03+00:00",
                 "fim": "2026-12-26T18:13:03+00:00"},
                {"ensaio": "legit-ssh", "execucao": "1", "inicio": "2026-12-27T10:00:00.250000+00:00",
                 "fim": "2026-12-27T10:00:05.500000+00:00"}]
        out = {c["id"]: c for c in janelas.build(rows, por_execucao=True)}
        self.assertEqual(out["c3-1"]["end"], "2026-12-26T18:13:04+00:00")      # truncado: +1 s
        self.assertEqual(out["legit-ssh-1"]["end"], "2026-12-27T10:00:05.500000+00:00")
        self.assertEqual((out["c3-1"]["label"], out["c3-1"]["technique"]), ("ataque", "brute_force"))
        self.assertEqual(out["legit-ssh-1"]["label"], "legitimo")


class TestCli(unittest.TestCase):
    def _run(self, out, scenarios):
        return main(["--apache", os.path.join(EXEMPLOS, "access.log"),
                     "--auth", os.path.join(EXEMPLOS, "auth.log"),
                     "--auth", os.path.join(EXEMPLOS, "auth.log"),          # o mesmo ficheiro duas vezes
                     "--suricata-fast", os.path.join(EXEMPLOS, "fast.log"),
                     "--suricata-eve", os.path.join(EXEMPLOS, "eve.json"),
                     "--fail2ban", os.path.join(EXEMPLOS, "fail2ban.log"),
                     "--scenarios", scenarios, "-o", out])

    def test_execucao_completa(self):
        with tempfile.TemporaryDirectory() as out:
            self.assertEqual(self._run(out, os.path.join(EXEMPLOS, "cenarios.json")), 0)
            for name in ("eventos.csv", "resumo.csv", "relatorio.json", "relatorio.html", "grafico.svg"):
                self.assertTrue(os.path.isfile(os.path.join(out, name)), name)
            with open(os.path.join(out, "relatorio.json"), encoding="utf-8") as fh:
                doc = json.load(fh)
            self.assertEqual(doc["tool"], "Hydra Lab Report")
            self.assertEqual(doc["parse_stats"]["openssh"]["duplicates"], 14)   # a cópia foi descartada
            with open(os.path.join(out, "eventos.csv"), encoding="utf-8") as fh:
                content = fh.read()
            self.assertNotIn("password=exemplo", content)        # nada sensível nos ficheiros exportados
            with open(os.path.join(out, "eventos.csv"), encoding="utf-8") as fh:
                self.assertGreater(len(list(csv.DictReader(fh))), 30)

    def test_metricas_com_janelas_rotuladas(self):
        cen = {"scenarios": [
            {"id": "EX-HTTP", "start": "2030-01-01T10:00:00+00:00", "end": "2030-01-01T10:01:00+00:00",
             "label": "ataque", "technique": "brute_force"},
            {"id": "EX-SSH", "start": "2030-01-01T10:04:00+00:00", "end": "2030-01-01T10:20:00+00:00",
             "label": "ataque", "technique": "spraying"},
            {"id": "legit-vazio", "start": "2030-01-01T11:00:00+00:00", "end": "2030-01-01T11:10:00+00:00",
             "label": "legitimo"}]}
        with tempfile.TemporaryDirectory() as out:
            path = os.path.join(out, "cen.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(cen, fh)
            self.assertEqual(self._run(out, path), 0)
            with open(os.path.join(out, "metricas.csv"), encoding="utf-8") as fh:
                rows = {r["avaliacao"]: r for r in csv.DictReader(fh)}
            self.assertEqual((rows["padrao_password_spraying"]["VP"], rows["padrao_password_spraying"]["VN"]),
                             ("1", "2"))
            self.assertEqual(rows["atividade_suspeita"]["FN"], "0")

    def test_sem_ficheiros(self):
        self.assertEqual(main([]), 2)

    def test_ficheiro_inexistente(self):
        self.assertEqual(main(["--apache", "/nao/existe.log"]), 2)


if __name__ == "__main__":
    unittest.main()
