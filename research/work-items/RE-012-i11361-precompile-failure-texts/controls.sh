#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Five faults in src/evm; each must fail the tests. Run from the repository root.
set -u
T="env CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=work/target cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test evm_simulation_context"
fault() {
    local file=src/evm/src/$1 from=$2 to=$3 name=$4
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
    elif $T >/dev/null 2>&1; then echo "control $name: NOT rejected"; status=1
    else echo "control $name: rejected"; fi
    mv "$file.orig" "$file"
    touch "$file"
}
status=0
fault interpreter.rs "inp.depth == 0)" "inp.depth == 1)" "reason for an inner call only"
fault executor.rs "=> {
                    PrecompileResult::Failed(None)" "=> {
                    PrecompileResult::Failed(Some(crate::PrecompileError::Bn254PairLength))" "a read precompile has a reason"
fault bls12_381/mod.rs "if let Err(error) = check_padding(input) {" "if let Err(error) = check_padding(&input[..BLS12_PAIRING_PAIR_LEN]) {" "pairing checks the padding of the first pair only"
fault bls12_381/mod.rs "let points = check_padding(input).and_then(|()| Ok((decode_g1(&a_buf, false)?" "let points = Ok(()).and_then(|()| Ok((decode_g1(&a_buf, false)?" "G1 addition checks the padding point by point"
fault bn254.rs "ok_or(PrecompileError::Bn254FieldPointNotAMember)" "ok_or(PrecompileError::Bn254AffineGFailedToCreate)" "wide coordinate has the curve text"
exit $status
