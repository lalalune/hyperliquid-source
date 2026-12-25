#!/bin/bash
set -euo pipefail
p=research/work-items/RE-016-node115-raw-response-translation/expected-response
s=src/node115-raw-response-translation
w=$(mktemp -d work/response-fmt-XXXXXX)
rustc -V
sha256sum "$s/expected.rs" "$p/probe.rs"
for i in 1 2; do
    rustc --crate-type lib --edition 2024 -O --emit=obj "$s/expected.rs" -o "$w/$i.o"
    section=$(objdump -h "$w/$i.o" | awk '/expected.*Expected\$u20/{print $2}')
    test -n "$section"
    objcopy --dump-section "$section=$w/$i.raw" "$w/$i.o"
    rustc --edition 2024 -O -C lto=fat "$p/probe.rs" -o "$w/probe$i"
    "$w/probe$i"
done
cmp "$w/1.raw" "$w/2.raw"
python3 -B "$p/check.py" "$w/1.raw" "$w/probe1" "$w/probe2"
