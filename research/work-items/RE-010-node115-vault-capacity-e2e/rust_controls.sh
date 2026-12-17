#!/usr/bin/env bash
# Corruption controls for RE-010-node115-vault-capacity-e2e. Each edit of a temporary copy of one crate must
# make its end-to-end vector test fail; the unmodified copies must pass. Sibling crates that the copies reach
# by relative path (position-modes, the shared vector file) are symlinked. Run from the repository root.
set -u
export RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN:-1.95.0}
mkdir -p work
tmp=$(mktemp -d -p work)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/src"
ln -s "$PWD/src/node115-margin-range" "$tmp/src/node115-margin-range"
status=0
# run EXPECT CRATE TEST FILE NAME FROM TO: replace every occurrence of FROM in FILE of a fresh copy of CRATE.
run() {
  expect=$1 crate=$2 test=$3 file=$4 name=$5 from=$6 to=$7
  rm -rf "$tmp/src/$crate"
  cp -r "src/$crate" "$tmp/src/$crate"
  rm -rf "$tmp/src/$crate/target"
  if [ "$crate" = node115-quantity-source ]; then
    rm -rf "$tmp/src/node115-vault-weight-update"
    ln -s "$PWD/src/node115-vault-weight-update" "$tmp/src/node115-vault-weight-update"
  fi
  if ! sites=$(python3 - "$tmp/src/$crate/$file" "$from" "$to" <<'PY'
import pathlib, sys
path, old, new = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
text = path.read_text()
assert text.count(old), old
path.write_text(text.replace(old, new))
print(text.count(old))
PY
  ); then
    echo "$crate $name: pattern not found (invalid control)"; status=1; return
  fi
  args=(--offline --locked --quiet --manifest-path "$tmp/src/$crate/Cargo.toml" --test "$test"
        --target-dir "work/target/capacity-controls-$crate")
  if ! cargo test "${args[@]}" --no-run >/dev/null 2>&1; then
    echo "$crate $name: does not build (invalid control)"; status=1; return
  fi
  if cargo test "${args[@]}" >/dev/null 2>&1; then verdict=pass; else verdict=fail; fi
  if [ "$verdict" = "$expect" ]; then mark=ok; else mark=MISMATCH; status=1; fi
  echo "$crate $name: $sites site(s); $test $verdict; expected $expect: $mark"
}
w=node115-vault-weight-update
# source_rows (0x3beb980 mode 4, flag 0; 0x448b868..0x448b873)
run fail $w capacity_vectors amount.rs skip_low_tag_byte 'source_cap.is_some() && row[0] as u32 != 0' 'source_cap.is_some() && row[0] as u8 != 0'
run fail $w capacity_vectors amount.rs skip_disabled 'source_cap.is_some() && row[0] as u32 != 0' 'false && row[0] as u32 != 0'
run fail $w capacity_vectors amount.rs uncapped_divisor 'divisor.min(u64::from(cap))' 'divisor'
run fail $w capacity_vectors amount.rs cap_as_maximum 'divisor.min(u64::from(cap))' 'divisor.max(u64::from(cap))'
run fail $w capacity_vectors amount.rs requirement_from_magnitude '(product, quotient, 0)' '(product, magnitude, 0)'
run fail $w capacity_vectors amount.rs lazy_default_on_miss_only '.unwrap_or(self.fallback.get_or_init(T::default))' '.unwrap_or_else(|| self.fallback.get_or_init(T::default))'
run fail $w capacity_vectors amount.rs linear_group_probe 'start = (start + step) & mask;' 'start = (start + 16) & mask;'
# capacity (0x446be3f..0x446bf33)
run fail $w capacity_vectors lib.rs requirement_unchecked 'i64::try_from(sums.reserve).map_err(|_| CapacityStop::RequirementOutOfRange)?;' 'sums.reserve as i64;'
run fail $w capacity_vectors lib.rs difference_saturates_up 'report(CapacityOverflow::Difference);
                    i64::MIN' 'report(CapacityOverflow::Difference);
                    i64::MAX'
run fail $w capacity_vectors lib.rs exemption_ignored 'let withheld = if exempt(source) {' 'let withheld = if exempt(source) && false {'
run fail $w capacity_vectors lib.rs reserve_before_exemption 'let withheld = if exempt(source) {
            0
        } else {
            reserve(source).unwrap_or(0)
        };' 'let early = reserve(source);
        let withheld = if exempt(source) { 0 } else { early.unwrap_or(0) };'
run fail $w capacity_vectors lib.rs no_zero_clamp 'Ok((difference.max(0) as u64).saturating_sub(withheld))' 'Ok((difference as u64).saturating_sub(withheld))'
run fail $w capacity_vectors lib.rs exempt_list_short '        || address
            == &[
                223, 194, 75, 7,' '        || address
            == &[
                223, 194, 75, 8,'
run pass $w capacity_vectors lib.rs unmodified 'Ok((difference.max(0) as u64).saturating_sub(withheld))' 'Ok((difference.max(0) as u64).saturating_sub(withheld))'
q=node115-quantity-source
run fail $q capacity_vectors_115 lib.rs skip_low_tag_byte 'if row.tag != 0 {' 'if row.tag & 0xff != 0 {'
run fail $q capacity_vectors_115 lib.rs uncapped_mode_one 'position_modes::dispatch(4, row.divisor, context.cap)' 'position_modes::dispatch(1, row.divisor, context.cap)'
run fail $q capacity_vectors_115 lib.rs modulus_1000 'let oracle_index = (row.key % 10_000) as usize;' 'let oracle_index = (row.key % 1_000) as usize;'
run fail $q capacity_vectors_115 lib.rs special_ignored 'let reserve = if SPECIAL.contains(&address) {' 'let reserve = if false && SPECIAL.contains(&address) {'
run fail $q capacity_vectors_115 lib.rs no_zero_clamp 'Ok((difference.max(0) as u64).saturating_sub(reserve))' 'Ok((difference as u64).saturating_sub(reserve))'
run fail $q capacity_vectors_115 lib.rs requirement_masked 'let required = i64::try_from(requirement)' 'let required = i64::try_from(requirement & (u64::MAX >> 1))'
run pass $q capacity_vectors_115 lib.rs unmodified 'if row.tag != 0 {' 'if row.tag != 0 {'
exit $status
