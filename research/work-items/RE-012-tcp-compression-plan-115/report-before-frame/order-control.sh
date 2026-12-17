#!/bin/bash
set -eu
c=src/node115-tcp-compression-plan
out=$(mktemp -d work/mt-order.XXXXXXXX)
lib=$out/libnode115_tcp_compression_plan.rlib
sed '/report(self.input_len, selected);/i\        frame(selected, marker)?;' "$c/src/lib.rs" >"$out/lib.rs"
rustc +1.95.0 --edition=2024 --crate-type rlib --crate-name node115_tcp_compression_plan "$out/lib.rs" -o "$lib"
rustc +1.95.0 --test --edition=2024 "$c/tests/report.rs" --extern node115_tcp_compression_plan="$lib" -o "$out/report"
status=0
"$out/report" --test-threads=1 >"$out/result" 2>&1 || status=$?
cat "$out/result"
test "$status" = 101
grep -q 'report_survives_wire_failure_and_inner_prefix_truncation ... FAILED' "$out/result"
grep -q '1 passed; 1 failed' "$out/result"
