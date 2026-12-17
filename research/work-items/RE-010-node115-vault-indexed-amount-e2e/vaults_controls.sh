#!/usr/bin/env bash
# Corruption controls for the vaults half of RE-010-node115-vault-indexed-amount-e2e. Each control edits every
# occurrence of one pattern in a temporary copy of src/vaults/src/amount.rs, builds it and runs both tests of
# tests/indexed_amount_vectors_115.rs. "fail" expects at least one to fail; the unmodified copy must pass.
# Sibling crates are symlinked so that relative path dependencies and the shared vector file resolve.
# Run from the repository root.
set -u
export RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN:-1.95.0}
root=$(pwd)
mkdir -p work
tmp=$(mktemp -d -p work)
trap 'rm -rf "$tmp"' EXIT
for dir in "$root"/src/*/; do
  name=$(basename "$dir")
  [ "$name" = vaults ] || ln -s "$root/src/$name" "$tmp/$name"
done
cargo_test() {
  cargo test --offline --locked --quiet --manifest-path "$tmp/vaults/Cargo.toml" --test indexed_amount_vectors_115 \
    --target-dir work/target/indexed-amount-vaults-controls "$@" >/dev/null 2>&1
}
status=0
run() {
  expect=$1 name=$2 from=$3 to=$4
  rm -rf "$tmp/vaults"
  cp -r src/vaults "$tmp/vaults"
  if ! sites=$(python3 - "$tmp/vaults/src/amount.rs" "$from" "$to" <<'PY'
import pathlib, sys
path, old, new = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
text = path.read_text()
assert text.count(old), old
path.write_text(text.replace(old, new))
print(text.count(old))
PY
  ); then
    echo "$name: pattern not found (invalid control)"; status=1; return
  fi
  if ! cargo_test --no-run; then
    echo "$name: does not build (invalid control)"; status=1; return
  fi
  results=() verdict=pass
  for test in packed_amount_matches_node115_0x44a9430_end_to_end \
      vault_amount_with_third_matches_node115_0x44a9430_after_address_selection; do
    if cargo_test -- --exact "$test"; then results+=(pass); else results+=(fail); verdict=fail; fi
  done
  if [ "$verdict" = "$expect" ]; then mark=ok; else mark=MISMATCH; status=1; fi
  echo "$name: $sites site(s); packed_amount ${results[0]}, vault_amount_with_third ${results[1]}; expected $expect: $mark"
}
# base_entry_amount (0x448b800, mode 1)
run fail sign_limit_2_62 'if value >= (1u64 << 63) {' 'if value >= (1u64 << 62) {'
run fail tag_low_bit 'if row.tag == 1 {' 'if row.tag & 1 == 1 {'
run fail divisor_low_16 'let divisor = u64::from(row.divisor as u32);' 'let divisor = u64::from(row.divisor as u16);'
run fail second_unclamped 'let second = total.max(0) as u64;' 'let second = total as u64;'
# accumulate_rows / convert_cell (0x3beb980 called with edx = 1, ecx = 1)
run fail modulus_1000 'let index = (key % 10_000) as usize;' 'let index = (key % 1_000) as usize;'
run fail tagged_rows_skipped '        selected.start,
        true,' '        selected.start,
        false,'
run fail row_overflow_uncounted '        if entry.offset_overflowed {
            acc.signed_overflows += 1;
        }' ''
# held_amount (0x45584b0 ring entries [key, held, ..] and tree values [held, ..])
run fail held_ring_word_2 '.map_or(0, |row| row[1]),' '.map_or(0, |row| row[2]),'
run fail held_tree_word_1 'HeldStore::Tree(rows) => rows.get(&0).map_or(0, |value| value[0]),' 'HeldStore::Tree(rows) => rows.get(&0).map_or(0, |value| value[1]),'
# packed_amount stop mapping
run fail bounds_len_zero 'conversion_stop(e, values.len())' 'conversion_stop(e, 0)'
run pass unmodified 'if row.tag == 1 {' 'if row.tag == 1 {'
exit $status
