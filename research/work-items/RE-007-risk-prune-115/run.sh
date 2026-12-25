#!/usr/bin/env bash
# RE-007 #3916. Link offline Rust probes and inspect their original object files.
set -euo pipefail
p=research/work-items/RE-007-risk-prune-115
ref=src/node115-risk-spot-keyed-refresh
pf=research/work-items/RE-015-node115-par-filter-map-warning/harness/pfm/src
w=${W:-work/risk-prune}
mkdir -p "$w"
out=$(mktemp -d "$w"/objects.XXXXXXXX)
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
echo "RE-007 #3916 · bash $p/run.sh${*:+ $*}"
sha256sum artifacts/node/115/hl-node
rustc +1.95.0 -vV
cargo +1.95.0 -V
python3 -B -c 'import sys, capstone, elftools; print("Python",sys.version.split()[0],"Capstone",capstone.__version__,"pyelftools",elftools.__version__)'
sha256sum "$p"/*.rs "$pf"/*.rs "$ref"/Cargo.{toml,lock} src/global-constants/Cargo.{toml,lock} src/node115-base/src/l1_map.rs

# Keep only dependency caches in common. Nothing in the live source tree is edited.
cargo +1.95.0 build --release --offline --locked --manifest-path "$ref/Cargo.toml" \
    --target-dir "$w/target" -j1 >"$out/keyed.log" 2>&1 || { tail "$out/keyed.log"; exit 1; }
RUSTFLAGS=-Cembed-bitcode=yes cargo +1.95.0 build --release --offline --locked \
    --manifest-path src/global-constants/Cargo.toml --target-dir "$w/constants" -j1 \
    >"$out/const.log" 2>&1 || { tail "$out/const.log"; exit 1; }
grep -h '^warning:' "$out/"*.log || true
d="$w/target/release/deps"
constants="$w/constants/release"
map=("$d"/libindexmap-*.rlib)
jem=("$d"/libtikv_jemallocator-*.rlib)
rayon=("$d"/librayon-*.rlib)
test "${#map[@]}:${#jem[@]}:${#rayon[@]}" = 1:1:1
common=(-O -Coverflow-checks=yes -L "dependency=$d" --extern "tikv_jemallocator=${jem[0]}")
link=(-Clto=thin -Csave-temps -Cllvm-args=-threads=1 --emit=link)
users=(--edition=2021 --extern "rayon=${rayon[0]}" --extern "indexmap=${map[0]}")
for round in a b; do
    dir=$out/$round
    mkdir -p "$dir"/{pfm,prune,writer}
    rustc +1.95.0 -O -Cembed-bitcode=yes -Ccodegen-units=16 --edition=2021 \
        --crate-name pfm --crate-type rlib -Coverflow-checks=yes \
        --extern "global_constants=$constants/libglobal_constants.rlib" \
        -L "dependency=$constants/deps" --out-dir "$dir/pfm" "$pf/lib.rs"
    cp "$p/prune.rs" "$dir/prune/main.rs"
    cp "$p/genesis.rs" "$dir/writer/"
    python3 -B - "$dir/writer/map.rs" "$p/borrowed.rs" <<'PY'
from pathlib import Path
import sys
s = Path("src/node115-base/src/l1_map.rs").read_text()
# As in RE-004-genesis-existing-115, let the optimizer merge the two bounds failures.
for method in ("insert", "into_mut"):
    sig = f"    pub fn {method}(self"
    key = "    #[inline(always)]\n" + sig
    assert s.count(key) == 1
    s = s.replace(key, sig)
for method in ("entry", "or_default"):
    sig = f"    pub fn {method}("
    assert s.count(sig) == 1
    s = s.replace(sig, "    #[inline(never)]\n" + sig)
Path(sys.argv[1]).write_text(s + "\n" + Path(sys.argv[2]).read_text())
PY
    rustc +1.95.0 "${users[@]}" "${common[@]}" "${link[@]}" -Ccodegen-units=32 \
        -Cllvm-args=-locally-hot-callsite-threshold=350 \
        --extern "pfm=$dir/pfm/libpfm.rlib" -L "dependency=$constants/deps" \
        --remap-path-prefix="$dir/prune"=prune --out-dir "$dir/prune" "$dir/prune/main.rs"
    writer=(--edition 2024 -Ccodegen-units=16 -A dead_code -Cllvm-args=-inline-threshold=275
            --remap-path-prefix="$dir/writer"=genesis)
    rustc +1.95.0 "${writer[@]}" "${common[@]}" "${link[@]}" -Cembed-bitcode=yes \
        --out-dir "$dir/writer" "$dir/writer/genesis.rs"
    echo "linked $round"
    if test "$round" = a; then
        rustc +1.95.0 "${users[@]}" -L "dependency=$d" --test "$dir/prune/main.rs" -o "$dir/prune-tests"
        RAYON_NUM_THREADS=2 "$dir/prune-tests" --test-threads=1
        rustc +1.95.0 "${writer[@]}" "${common[@]}" --test "$dir/writer/genesis.rs" -o "$dir/writer-tests"
        "$dir/writer-tests" --test-threads=1
        # Same writer with a copied key and the ordinary by-value map entry.
        mkdir "$dir/owned"
        sed 's/(ref key, amount)/(key, amount)/;s/row.users.user_entry(key)/row.users.entry(key)/' \
            "$dir/writer/genesis.rs" >"$dir/owned/genesis.rs"
        cp "$dir/writer/map.rs" "$dir/owned/"
        rustc +1.95.0 "${writer[@]}" "${common[@]}" "${link[@]}" -Cembed-bitcode=yes \
            --remap-path-prefix="$dir/owned"=genesis --out-dir "$dir/owned" "$dir/owned/genesis.rs"
    fi
done
python3 -B "$p/verify.py" "$out" "$@"
