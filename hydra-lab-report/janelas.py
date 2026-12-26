"""Converte resultados/repeticoes/janelas.csv no ficheiro de cenários da ferramenta.

Por omissão, cria uma janela por cenário (do início da primeira execução ao fim da
última, mais 1 s). Com --por-execucao, cria uma janela por execução; só é fiável
quando o janelas.csv tem frações de segundo, porque execuções com menos de 1 s
(como as do C3) partilham o mesmo segundo.

Uso:  python3 janelas.py ../resultados/repeticoes/janelas.csv cenarios-lab.json [--por-execucao]
"""

import csv
import json
import sys
from datetime import datetime, timedelta


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    origem, destino = argv[0], argv[1]
    por_execucao = "--por-execucao" in argv[2:]
    with open(origem, encoding="utf-8") as fh:
        linhas = list(csv.DictReader(fh))
    janelas = {}
    for r in linhas:
        chave = "%s-%s" % (r["ensaio"], r["execucao"]) if por_execucao else r["ensaio"]
        ini = datetime.fromisoformat(r["inicio"])
        fim = datetime.fromisoformat(r["fim"]) + timedelta(seconds=1)   # o fim foi truncado ao segundo
        if chave in janelas:
            janelas[chave] = (min(janelas[chave][0], ini), max(janelas[chave][1], fim))
        else:
            janelas[chave] = (ini, fim)
    cenarios = [{"id": k, "start": a.isoformat(), "end": b.isoformat()} for k, (a, b) in janelas.items()]
    with open(destino, "w", encoding="utf-8") as fh:
        json.dump({"scenarios": cenarios}, fh, indent=2)
    print("%d janelas criadas em %s" % (len(cenarios), destino))
    for c in cenarios:
        print("  %-8s %s -> %s" % (c["id"], c["start"], c["end"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
