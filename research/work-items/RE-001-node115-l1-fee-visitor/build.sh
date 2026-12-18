#!/usr/bin/env bash
set -euo pipefail
parent=research/work-items/RE-001-node115-l1-fee-insert
mkdir -p work/l1-fee-visitor
for model in date named; do
    script=work/l1-fee-visitor/$model.sh
    sed -e "s/l1-fee-date/l1-fee-${model}16/" \
        -e 's/for run in first second/for run in first/' \
        -e 's/alt_state_decode.codegen-units=5/alt_state_decode.codegen-units=16/' \
        "$parent/date.sh" > "$script"
    if [ "$model" = named ]; then
        python3 - "$script" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text().replace("'pub struct FeeRateMap {','impl From<FeeRateMapSerde> for FeeRateMap',","")
s = s.replace('dest.write_text(text)',"""dest.write_text(text.replace('#[derive(De)] #[serde(from = "FeeRateMapSerde")]', '#[derive(De, Default)] #[serde(from = "FeeRateMapSerde")]'))""")
p.write_text(s)
PY
    fi
    bash "$script"
done
