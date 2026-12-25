#!/usr/bin/env bash
# Positive builds for two observed old decoder field mismatches.
set -euo pipefail
out=$(realpath -m "$1")
p=research/work-items
cpu=x86_64-unknown-linux-gnu
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
cargo_args=(--release --offline --locked -j 1)
# Correct names only in staged copies. Keep the two original builds as
# explicit negatives. TwapState follows RE-006-node115-twap-state-reader-196e3a0.
# For Trigger, take the name from the sibling book decoder.
alt="$p/RE-008-alt-book-user-state-decoders/harness"
fam="$p/RE-008-fam-a-order-decoders/state"
corrected="$out/corrected"
mkdir -p "$corrected/$p/RE-008-alt-book-user-state-decoders" \
         "$corrected/$p/RE-008-fam-a-order-decoders"
ln -s "$PWD/src" "$corrected/src"
ln -s "$PWD/$p/RE-001-node115-alt-indexmap-dupkey-visitors" "$corrected/$p/"
cp -R "$alt" "$corrected/$alt"
cp -R "$fam" "$corrected/$fam"
python3 -B - "$corrected/$alt/l/src/book.rs" "$corrected/$fam/l/src/book.rs" <<'PY'
from pathlib import Path
import sys
alt, fam = map(Path, sys.argv[1:])
t = alt.read_text()
old = "pub n: u64, pub t: Time,"
assert t.count(old) == 1
alt.write_text(t.replace(old, "pub t: u64, pub n: Time,"))
f = fam.read_text()
name = 'rename = "m", alias = "isMarket"'
prior = 'rename = "i", alias = "isMarket"'
assert t.count(name) == f.count(prior) == 1
fam.write_text(f.replace(prior, name))
PY
for model in "$alt" "$fam" "$fam second"; do
  manifest="${model% second}"
  select=()
  if [[ $model != "$manifest" ]]; then select=(--features second); fi
  CARGO_TARGET_DIR="$out/fixed" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
    RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0' \
    cargo +1.95.0 rustc "${cargo_args[@]}" --target "$cpu" \
    --manifest-path "$corrected/$manifest/b/Cargo.toml" "${select[@]}" -- -Clinker=true
done
