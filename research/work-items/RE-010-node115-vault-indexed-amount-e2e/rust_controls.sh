#!/usr/bin/env bash
# Corruption controls for RE-010-node115-vault-indexed-amount-e2e. Each edit of a temporary copy of
# src/node115-vault-weight-update must make tests/indexed_amount_vectors.rs fail; the unmodified copy must
# pass. Run from the repository root.
set -u
export RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN:-1.95.0}
crate=src/node115-vault-weight-update
mkdir -p work
tmp=$(mktemp -d -p work)
trap 'rm -rf "$tmp"' EXIT
cargo_test() {
  cargo test --offline --locked --quiet --manifest-path "$tmp/c/Cargo.toml" --test indexed_amount_vectors \
    --target-dir work/target/indexed-amount-controls "$@" >/dev/null 2>&1
}
status=0
# Each control edits every occurrence of one pattern in amount.rs, then runs both end-to-end tests
# (`amount` with forms swapped, then `amount_with_parameters`). "fail" expects at least one to fail.
run() {
  expect=$1 name=$2 from=$3 to=$4
  rm -rf "$tmp/c"
  cp -r "$crate" "$tmp/c"
  if ! sites=$(python3 - "$tmp/c/amount.rs" "$from" "$to" <<'PY'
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
  for test in amount_matches_node115_0x44a9430_end_to_end amount_with_parameters_matches_node115_0x44a9430_end_to_end; do
    if cargo_test -- --exact "$test"; then results+=(pass); else results+=(fail); verdict=fail; fi
  done
  if [ "$verdict" = "$expect" ]; then mark=ok; else mark=MISMATCH; status=1; fi
  echo "$name: $sites site(s); amount ${results[0]}, amount_with_parameters ${results[1]}; expected $expect: $mark"
}
# address lookups (0x4716be0/0x4716cc0, 0x4717440, 0x3ee6740/0x3ee69c0)
run fail hash_length_19 'block[23] = 20;' 'block[23] = 19;'
run fail linear_group_probe 'start = (start + step) & mask;' 'start = (start + 16) & mask;'
run fail deleted_ends_probe 'if group.contains(&0xff) {' 'if group.contains(&0xff) || group.contains(&0x80) {'
run fail compare_16_bytes 'if row.key == *key {' 'if row.key[..16] == key[..16] {'
run fail single_row_unchecked '[row] => return (row.key == *key).then_some(&row.value),' '[row] => return Some(&row.value),'
run fail lazy_default_on_miss_only '.unwrap_or(self.fallback.get_or_init(T::default))' '.unwrap_or_else(|| self.fallback.get_or_init(T::default))'
# base conversion (0x3beb980, 0x448b800)
run fail empty_start_zero '            cell.start
' '            0
'
run fail conversion_start_zero 'total: self.start,' 'total: 0,'
run fail modulus_1000 'let index = (key % 10_000) as usize;' 'let index = (key % 1_000) as usize;'
run fail parameter_word_3 '})?[4];' '})?[3];'
run fail tag_low_bit 'let (total, reserve, offset) = if row[0] as u32 == 1 {' 'let (total, reserve, offset) = if row[0] & 1 == 1 {'
run fail divisor_low_16 'let divisor = row[0] >> 32;' 'let divisor = (row[0] >> 32) & 0xffff;'
run fail reserve_unclamped '(adjusted, adjusted.max(0) as u64, offset)' '(adjusted, adjusted as u64, offset)'
run fail adjusted_reports_unsigned 'report(BaseOverflow::Signed);
                sums.adjusted_start.saturating_add(offset)' 'report(BaseOverflow::Unsigned);
                sums.adjusted_start.saturating_add(offset)'
# settlement and order (0x44a94dd..0x44a96d8)
run fail held_ignored 'let held = self.held.lookup(&key).balances.held();' 'let held = 0 * self.held.lookup(&key).balances.held();'
run fail held_before_conversion 'let cell = self.base.lookup(&key);' 'let _early = self.held.lookup(&key); let cell = self.base.lookup(&key);'
run fail divide_by_128 'base.checked_add((total / 100) as i64)' 'base.checked_add((total / 128) as i64)'
run pass unmodified 'block[23] = 20;' 'block[23] = 20;'
exit $status
