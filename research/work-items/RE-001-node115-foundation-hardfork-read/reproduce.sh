#!/usr/bin/env bash
# Raw reproduction log for RE-001-node115-foundation-hardfork-read (run from the repository root).
set -euo pipefail
p=research/work-items/RE-001-node115-foundation-hardfork-read
W=work/re001-hardfork-read
rm -rf "$W"; mkdir -p "$W"
rustc +1.95.0 -vV
python3 -c 'import sys, elftools; print(sys.version.split()[0], "pyelftools", elftools.__version__)'
CARGO_TARGET_DIR="$PWD/$W/locks" cargo +1.95.0 build -q --offline --locked --release --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml -j4 2>/dev/null
CARGO_TARGET_DIR="$PWD/$W/base" CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true cargo +1.95.0 build -q --offline --locked --release --manifest-path src/node115-base/Cargo.toml -j4 --lib 2>/dev/null
bash research/work-items/RE-012-node115-read-counter-5647da0/build.sh "$W/utc" > /dev/null 2>&1
D=("$W/locks/release/deps" "$W/base/release/deps" "$W/utc/target/release/deps")
echo "== build a"; bash "$p/build.sh" "$W/a" "${D[@]}" 2>/dev/null
echo "== build b"; bash "$p/build.sh" "$W/b" "${D[@]}" 2>/dev/null
echo "== control nosink"; HASHES_VARIANT=nosink bash "$p/build.sh" "$W/n" "${D[@]}" 2>/dev/null
for d in a b n; do nm -SC "$W/$d"/driver*probe*.o | grep -E 'probe::hashes$|Hashes' | sed "s|^|$d |"; done
echo "== verify with builds"; python3 -B "$p/verify.py" --builds "$W/a" "$W/b" --nosink "$W/n"
echo "== verify stored"; python3 -B "$p/verify.py"
echo "== test"; python3 -B -m pytest -q tests/test_node115_foundation_hardfork_read.py 2>&1 | tail -1
