#!/usr/bin/env bash
# Run only independent Rust and GNU tar tests on synthetic inputs.
set -euo pipefail
p=$(dirname "$0")
engine=${1:-src/node115-abci/src/engine}
out=${2:-work/abci-daily-archive}
tmp=$(mktemp -d work/archive-words.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
cp "$engine"/{evm_checkpoint,daily_archive,archive_marker}.rs "$tmp"/
cp src/node115-base/src/liner_date.rs "$p/words.rs" "$tmp"/
cp research/work-items/RE-009-node115-restore-directory-copy/files.rs "$tmp/renderer.rs"
flags=(--edition=2024 --target=x86_64-unknown-linux-gnu -L "dependency=$out/release/deps")
for name in chrono anyhow; do
    files=("$out/release/deps/lib$name"-*.rlib)
    test "${#files[@]}" = 1
    flags+=(--extern "$name=${files[0]}")
done
rustc +1.95.0 "${flags[@]}" --extern "shlex=$out/libshlex.rlib" "$tmp/words.rs" -o "$tmp/words"
"$tmp/words" | tee "$tmp/case.txt"
python3 -B "$p/membership.py" "$tmp/case.txt"
