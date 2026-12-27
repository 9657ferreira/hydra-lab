#!/usr/bin/env python3
"""Mascara o valor do PHPSESSID numa captura .pcap, sem alterar o tamanho do ficheiro.

Cada carácter do identificador é substituído por "x", para que os comprimentos dos
pacotes se mantenham e a captura continue legível pelo tcpdump e pelo Wireshark.
(As somas de verificação TCP dos pacotes alterados deixam de coincidir; isso não
afeta a leitura, e o Suricata do laboratório corre com -k none.)

Uso:  python3 scripts/validacao/mascarar-pcap.py capturas/c1-low.pcap
"""
import re
import sys

path = sys.argv[1]
data = open(path, "rb").read()
rx = re.compile(rb"(PHPSESSID=)([A-Za-z0-9,\-]+)")
count = 0


def repl(m):
    global count
    if set(m.group(2)) == {ord("x")}:
        return m.group(0)                     # já mascarado
    count += 1
    return m.group(1) + b"x" * len(m.group(2))


out = rx.sub(repl, data)
assert len(out) == len(data)
open(path, "wb").write(out)
left = len([m for m in rx.finditer(out) if set(m.group(2)) != {ord("x")}])
print("%d ocorrências mascaradas; valores por mascarar: %d; tamanho igual: %s" % (count, left, len(out) == len(data)))
