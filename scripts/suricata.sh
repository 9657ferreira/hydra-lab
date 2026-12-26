#!/usr/bin/env bash
# Corre o Suricata na bridge do laboratório só com as regras do trabalho.
# Os alertas ficam em /tmp/suricata-lab/fast.log.
#
# Uso:  sudo ./scripts/suricata.sh
#   noutro terminal:  tail -f /tmp/suricata-lab/fast.log
set -euo pipefail

mkdir -p /tmp/suricata-lab
# -k none: as interfaces virtuais não calculam checksums (offload); sem isto
# o Suricata ignoraria os pacotes por checksum inválido.
suricata -i br-lab -k none -S defesa/suricata/hydra.rules -l /tmp/suricata-lab
