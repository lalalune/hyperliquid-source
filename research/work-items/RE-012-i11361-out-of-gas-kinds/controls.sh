#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Four faults in src/evm; each must fail the tests. Run from the repository root.
set -u
T="env CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test evm_simulation_context"
I=src/evm/src/interpreter.rs
fault() {
    local file=$1 from=$2 to=$3 name=$4
    cp "$file" "$file.orig" || exit 2
    python3 - "$file" "$from" "$to" <<'PY' || { mv "$file.orig" "$file"; exit 2; }
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert text.count(old) == 1, old
open(path, "w").write(text.replace(old, new))
PY
    # A fault that does not compile proves nothing.
    if ! $T --no-run >/dev/null 2>&1; then echo "control $name: DOES NOT BUILD"; status=1
    elif $T out_of_gas_kinds >/dev/null 2>&1; then echo "control $name: NOT rejected"; status=1
    else echo "control $name: rejected"; fi
    mv "$file.orig" "$file"
    touch "$file"
}
status=0
fault $I "self.charge(cost).map_err(|_| Halt::MemoryOutOfGas)?;" "self.charge(cost)?;" "memory has the basic text"
fault $I "let offset = operand(offset)?;" "let offset = operand(offset).map_err(|_| Halt::MemoryOutOfGas)?;" "wide offset has the memory text"
fault $I "CallOutcome::halt(Halt::PrecompileOutOfGas)" "CallOutcome::halt(Halt::OutOfGas)" "precompile has the basic text"
fault $I "let (s, d) = (operand(src)?, operand(dst)?);" "let s = operand(src)?; f.grow(s, l)?; let d = operand(dst)?;" "MCOPY expands the memory before the second offset"
exit $status
