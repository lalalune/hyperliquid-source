#!/usr/bin/env bash
# Compare the VecDeque::binary_search_by our build calls with the node 115 callee at 0x4554ae0 (455 B), instruction by instruction
# with rip-relative and call displacements normalized.
set -eu
out=work/exchange-outcome-deploy-limit-link
cargo +1.95.0 build --manifest-path src/node115-exchange-outcome-deploy-limit/Cargo.toml --offline --locked --release --target-dir "$out" -q
bin="$out/release/exchange_outcome_deploy_limit"
a=$(nm -S "$bin" | awk '/binary_search_by/ {print $1, $2; exit}')
set -- $a
echo "built binary_search_by size $((0x$2)) B"
norm() { grep -P '^\s+[0-9a-f]+:' | sed -E 's/^\s+[0-9a-f]+:\s+//; s/<.*//; s/[0-9a-f]+ *$/X/; s/rip\+0x[0-9a-f]+/rip+R/; s/ *#.*//'; }
objdump -d --no-show-raw-insn -M intel --start-address=0x$1 --stop-address=$((0x$1 + 0x$2)) "$bin" | norm > "$out/built.s"
objdump -d --no-show-raw-insn -M intel --start-address=0x4554ae0 --stop-address=$((0x4554ae0 + 455)) artifacts/node/115/hl-node | norm > "$out/target.s"
echo "instructions: built $(wc -l < "$out/built.s"), target $(wc -l < "$out/target.s")"
diff "$out/built.s" "$out/target.s" && echo "normalized instruction streams equal"
