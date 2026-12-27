"""Converte ficheiros janelas.csv no ficheiro de janelas (cenários) da ferramenta.

Entrada: um ou mais CSV com as colunas ensaio,execucao,inicio,fim
(resultados/repeticoes/janelas.csv e, para os controlos legítimos,
resultados/controlos/janelas.csv). Saída: o argumento terminado em .json.

Por omissão, cria uma janela por ensaio (do início da primeira execução ao fim
da última). Com --por-execucao, cria uma janela por execução (ex.: c4a-3).

As horas sem frações de segundo foram truncadas: nesse caso o fim é alargado
1 s. Com frações de segundo (microssegundos), o fim é usado tal como está.

Rótulos para a avaliação (VP, VN, FP, FN):
  c1, c2, c3            -> ataque, brute_force
  c4a, c4b              -> ataque, spraying
  legit*, controlo*     -> legitimo
  outros                -> sem rótulo (não entram na avaliação)

Uso:
  python3 janelas.py ../resultados/repeticoes/janelas.csv [outros.csv ...] cenarios-lab.json [--por-execucao]
"""

import csv
import json
import sys
from datetime import datetime, timedelta


def label_for(ensaio):
    e = ensaio.lower()
    if e in ("c1", "c2", "c3"):
        return "ataque", "brute_force"
    if e in ("c4a", "c4b"):
        return "ataque", "spraying"
    if e.startswith("legit") or e.startswith("controlo"):
        return "legitimo", ""
    return "", ""


def _end(value):
    dt = datetime.fromisoformat(value)
    return dt if dt.microsecond else dt + timedelta(seconds=1)   # hora truncada ao segundo


def build(rows, por_execucao=False):
    janelas, ordem = {}, []
    for r in rows:
        chave = "%s-%s" % (r["ensaio"], r["execucao"]) if por_execucao else r["ensaio"]
        ini = datetime.fromisoformat(r["inicio"])
        fim = _end(r["fim"])
        if chave in janelas:
            a, b, ens = janelas[chave]
            janelas[chave] = (min(a, ini), max(b, fim), ens)
        else:
            janelas[chave] = (ini, fim, r["ensaio"])
            ordem.append(chave)
    out = []
    for k in ordem:
        a, b, ens = janelas[k]
        label, technique = label_for(ens)
        item = {"id": k, "start": a.isoformat(), "end": b.isoformat()}
        if label:
            item["label"] = label
        if technique:
            item["technique"] = technique
        out.append(item)
    return out


def main(argv):
    args = [a for a in argv if not a.startswith("--")]
    destinos = [a for a in args if a.endswith(".json")]
    origens = [a for a in args if not a.endswith(".json")]
    if len(destinos) != 1 or not origens:
        print(__doc__)
        return 2
    rows = []
    for origem in origens:
        with open(origem, encoding="utf-8") as fh:
            rows.extend(csv.DictReader(fh))
    cenarios = build(rows, "--por-execucao" in argv)
    with open(destinos[0], "w", encoding="utf-8") as fh:
        json.dump({"scenarios": cenarios}, fh, indent=2)
    print("%d janelas criadas em %s" % (len(cenarios), destinos[0]))
    for c in cenarios:
        print("  %-14s %s -> %s  %s" % (c["id"], c["start"], c["end"], c.get("label", "")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
