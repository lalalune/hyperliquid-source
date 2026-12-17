#!/bin/bash
set -eu
packet=research/work-items/RE-002-node115-elf-switch-tables
out=work/elf-switch
rustc +1.95.0 -Vv
for cfg in single paired; do
    mkdir -p "$out/$cfg"
    rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu -Copt-level=3 \
        -Coverflow-checks=yes -Clto=thin -Csave-temps -Ccodegen-units=1 \
        --cfg "$cfg" "$packet/switch.rs" --out-dir "$out/$cfg"
    sha256sum "$out/$cfg"/switch.switch.*.o
done
python3 -B "$packet/replay.py" --objects "$out" "$@"
