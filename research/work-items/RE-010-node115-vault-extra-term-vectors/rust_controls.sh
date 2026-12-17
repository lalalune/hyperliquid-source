#!/usr/bin/env bash
# Corruption controls for RE-010-node115-vault-extra-term-vectors. Each edit of a temporary copy of
# src/node115-vault-weight-update must make tests/extra_term_vectors.rs fail, except the edits marked
# "pass", which are equivalent under the vectors. Run from the repository root.
set -u
export RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN:-1.95.0}
crate=src/node115-vault-weight-update
mkdir -p work
tmp=$(mktemp -d -p work)
trap 'rm -rf "$tmp"' EXIT
cargo_test() {
  cargo test --offline --locked --quiet "$@" --manifest-path "$tmp/c/Cargo.toml" --test extra_term_vectors \
    --target-dir work/target/extra-term-controls >/dev/null 2>&1
}
run() {
  expect=$1 name=$2 from=$3 to=$4
  rm -rf "$tmp/c"
  cp -r "$crate" "$tmp/c"
  python3 - "$tmp/c/amount.rs" "$from" "$to" <<'PY'
import pathlib, sys
path, old, new = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
text = path.read_text()
assert text.count(old) == 1, old
path.write_text(text.replace(old, new))
PY
  if ! cargo_test --no-run; then
    echo "$name: does not build (invalid control)"
    return
  fi
  if cargo_test; then result=pass; else result=fail; fi
  echo "$name: tests $result (expected $expect)"
}
run fail factor_word_12 'factor[11 + 4 * lane]' 'factor[12 + 4 * lane]'
run fail borrow_rounds_down 'product.div_ceil(SCALE)' 'product / SCALE'
run fail missing_factor_is_zero '.ok_or(ExtraError::MissingFactor)?' '.unwrap_or(&[0; 22])'
run fail errors_add_one 'unwrap_or(0)' 'unwrap_or(1)'
run fail scale_1e12 'const SCALE: u128 = 100_000_000_000_000;' 'const SCALE: u128 = 1_000_000_000_000;'
run fail sum_not_reported 'report(AmountOverflow::UnsignedSum);' 'let _ = &mut report;'
run pass membership_gate_removed 'if store.zero().is_some()' 'if true'
run pass unmodified 'const SCALE' 'const SCALE'
