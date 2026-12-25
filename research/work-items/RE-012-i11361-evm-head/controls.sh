#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Four faults in hl-node; each must fail the restart test. Run from the repository root.
set -u
T="env CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test evm_restart"
fault() {
    local file=src/hl-node/src/$1 from=$2 to=$3 name=$4
    cp "$file" "$file.orig" || exit 2
    python3 - "$file" "$from" "$to" <<'PY' || { mv "$file.orig" "$file"; exit 2; }
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert old in text, old
open(path, "w").write(text.replace(old, new))
PY
    # A fault that does not compile proves nothing.
    if ! $T --no-run >/dev/null 2>&1; then echo "control $name: DOES NOT BUILD"; status=1
    elif $T >/dev/null 2>&1; then echo "control $name: NOT rejected"; status=1
    else echo "control $name: rejected"; fi
    mv "$file.orig" "$file"
    touch "$file"
}
status=0
fault engine.rs "let height = self.evm_head().saturating_add(1);" "let height = self.latest_height();" "new blocks take the L1 height"
fault http_server.rs '"eth_blockNumber" => format!("\"0x{:x}\"", eng.evm_head()),' '"eth_blockNumber" => format!("\"0x{:x}\"", eng.latest_height()),' "eth_blockNumber is the L1 height"
fault http_server.rs "fee_history::admit(params, || eng.evm_head())" "fee_history::admit(params, || eng.latest_height())" "fee history ends at the L1 height"
fault engine.rs "(EVM_BLOCKS_FILE, &evm_blocks)," "(EVM_BLOCKS_FILE, &Vec::new())," "the checkpoint loses the blocks"
exit $status
