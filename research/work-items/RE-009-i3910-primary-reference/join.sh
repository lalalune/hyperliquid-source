#!/usr/bin/env bash
# Reuse the archive-cross link recipe and substitute the exact entry8 guard.
set -euo pipefail
out=$(realpath "${1:?build root}")
units=32
C=research/work-items/RE-009-i3910-archive-cross
E=research/work-items/RE-009-i3910-entry8
evm=research/work-items/RE-011-node115-evm-block-writers/harness
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
CARGO_TARGET_DIR="$out/store/evm" cargo +1.95.0 build --offline --locked --release -j1 \
    --manifest-path "$evm/Cargo.toml" -p evm_ser
python3 -B - "$E/entry.rs" "$C/tracker.rs" "$out/tracker.rs" <<'PY'
from pathlib import Path
import sys
entry, tracker, dest = map(Path, sys.argv[1:])
a, b = entry.read_text(), tracker.read_text()
guard = a[a.index('            let part = std::iter::once'):a.index('            #[cfg(ctl_guard)]')]
prior = '            if let Some(l) = Self::key(rest) {'
if b.count(prior) != 1:
    raise ValueError('tracker guard')
dest.write_text(b.replace(prior, guard + '            if let Some(l) = part {'))
PY
# Same codegen options and group as the original linked case.
bash -c "$(sed -e '/^rm app.a/i\ar t app.a | grep -E "^app[.].*rcgu[.]o$" | xargs ar x app.a' \
               "$C/link.sh")" "$C/link.sh" "$out/store" "$out/linked" "cgu$units"
export PRIMARY_GUARD="$out/tracker.rs"
bash -c "$(sed -e '/^cp .*tracker.*rs/a\cp "$PRIMARY_GUARD" tracker.rs' \
               -e '/^rm app.a/i\ar t app.a | grep -E "^app[.].*rcgu[.]o$" | xargs ar x app.a' \
               "$C/link.sh")" "$C/link.sh" "$out/store" "$out/guard" "cgu$units"
