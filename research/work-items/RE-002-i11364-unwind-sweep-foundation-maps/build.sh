#!/usr/bin/env bash
# Compile local MIT probes and keep the compiler's relocatable objects. No executable is run.
set -euo pipefail
out=${1:?pass an empty output directory}
mkdir -p "$out"
out=$(realpath "$out")
items=research/work-items
python3 -B - "$out" <<'PY'
from pathlib import Path
import runpy
import sys
for packet in ("RE-001-node115-base-l1map-from-iter", "RE-001-node115-seqmap-debug",
               "RE-008-node115-l1map-entry-layouts"):
    src = Path("research/work-items").resolve() / packet
    out = Path(sys.argv[1]) / packet
    out.mkdir()
    build = runpy.run_path(str(src / "verify.py"))["build"]
    if packet.endswith("-layouts"):
        build(out)
    else:
        build(src / "probe.rs", out)
    print(packet, flush=True)
PY
for pair in rate:occurrences rayon:pool; do
    CARGO_TARGET_DIR="$out/${pair%:*}" cargo +1.95.0 build --release --locked --offline -j2 \
        --manifest-path "research/work-items/RE-001-node115-foundation-${pair#*:}/Cargo.toml"
done
for name in lock-owned lock-results lock-shared; do
    packet=RE-001-node115-foundation-$name
    echo "$packet"
    mkdir -p "$out/$packet"
    # The probes copy lock_id.rs into the build tree. Its held submodule must follow.
    for subdir in . vector slice snapshot; do
        mkdir -p "$out/$packet/$subdir"
        cp -r src/node115-base/src/lock_id "$out/$packet/$subdir/"
    done
    bash "research/work-items/$packet/build.sh" "$out/$packet" "$out/rate/release/deps" "$out/rayon/release/deps"
done

CARGO_PROFILE_RELEASE_LTO=thin CARGO_TARGET_DIR="$out/base-thin" cargo +1.95.0 build -j 3 --manifest-path src/node115-base/Cargo.toml --release --locked --offline
d=$out/base-thin/release/deps
rate=$out/rate/release/deps
for family in demotion lookup; do
    packet=RE-001-node115-foundation-map-$family
    mkdir -p "$out/$packet"
    rustc +1.95.0 --crate-name demote --edition=2024 -Copt-level=3 -Coverflow-checks=yes \
        -Crelocation-model=pie -Ccodegen-units=16 -Clto=thin -Csave-temps --out-dir "$out/$packet" \
        -L "dependency=$d" -L "dependency=$rate" --extern "node115_base=$(echo "$d"/libnode115_base-*.rlib)" \
        --extern "tikv_jemallocator=$(echo "$rate"/libtikv_jemallocator-*.rlib)" "$items/$packet/roots.rs"
done
