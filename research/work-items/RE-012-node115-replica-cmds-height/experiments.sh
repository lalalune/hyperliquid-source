#!/usr/bin/env bash
# Variant builds of the model; each prints verify.py --trial for one source or flag change.
# Usage: bash experiments.sh OUT   (rustc 1.95.0, offline; writes only below OUT)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
FINAL="heights.iter().flatten().copied().max().ok_or_else(|| anyhow!(\"no end heights found {heights:?}\"))"
run() {
    local name=$1 old=$2 new=$3 flags=$4 env=$5
    rm -rf "$out/src"; mkdir -p "$out/src"
    cp -r "$here/model" "$out/src/model"
    sed -i "s|\.\./\.\./\.\./\.\./\.\./src/|$here/../../../src/|; s|\.\./\.\./\.\./\.\./src/|$here/../../../src/|" "$out/src/model/node/Cargo.toml" "$out/src/model/Cargo.toml"
    python3 - "$out/src/model/node/src/startup.rs" "$old" "$new" <<PY
import sys
p, old, new = sys.argv[1:]
s = open(p).read()
for o, n in zip(old.split("|||"), new.split("|||")):
    assert o in s, o
    s = s.replace(o, n)
open(p, "w").write(s)
PY
    (cd "$out/src/model" && env $env RUSTC_BOOTSTRAP=1 RUSTFLAGS="-Zshare-generics=no $flags" CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build --release --offline -q 2>/dev/null)
    printf "%s: " "$name"
    python3 -B "$here/verify.py" --model "$out/target/release/hl" --trial
}
run final "$FINAL" "$FINAL" "" "X=1"
run max-filter_map-copied-inside "$FINAL" "heights.iter().filter_map(|h| h.as_ref().ok().copied()).max().ok_or_else(|| anyhow!(\"no end heights found {heights:?}\"))" "" "X=1"
run max-of-refs-then-copied "$FINAL" "heights.iter().filter_map(|h| h.as_ref().ok()).max().copied().ok_or_else(|| anyhow!(\"no end heights found {heights:?}\"))" "" "X=1"
run anyhow-positional-arg "$FINAL" "heights.iter().flatten().copied().max().ok_or_else(|| anyhow!(\"no end heights found {:?}\", heights))" "" "X=1"
run literal-dir-name "REPLICA_CMDS);" "\"replica_cmds\");" "" "X=1"
run single-literal-anyhow-caller "anyhow!(\"bad a {a}\")|||anyhow!(\"bad b {b}\")" "anyhow!(\"bad a {}\", a)|||anyhow!(\"bad b {}\", b)" "" "X=1"
run let-else-bail "$FINAL" "let Some(h) = heights.iter().flatten().copied().max() else { anyhow::bail!(\"no end heights found {heights:?}\") }; Ok(h)" "" "X=1"
run cgu-2 "$FINAL" "$FINAL" "" "CARGO_PROFILE_RELEASE_CODEGEN_UNITS=2"
run cgu-16 "$FINAL" "$FINAL" "" "CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16"
run lto-fat "$FINAL" "$FINAL" "" "CARGO_PROFILE_RELEASE_LTO=fat"
run lto-off "$FINAL" "$FINAL" "" "CARGO_PROFILE_RELEASE_LTO=off"
run diag-tail-dup-size-8 "$FINAL" "$FINAL" "-Cllvm-args=-tail-dup-size=8" "X=1"
run diag-tail-dup-placement-threshold-8 "$FINAL" "$FINAL" "-Cllvm-args=-tail-dup-placement-threshold=8" "X=1"
