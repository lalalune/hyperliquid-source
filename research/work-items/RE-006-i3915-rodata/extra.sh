#!/usr/bin/env bash
# Additional inputs for the 64 new inventory consumers and remaining direct loads.
# Pass the same work root produced by build.sh and the stage name.
set -euo pipefail
out=$(realpath "$1")
p=research/work-items
cpu=x86_64-unknown-linux-gnu
export CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0
jem=("$out"/census/$cpu/release/build/tikv-jemalloc-sys-*/out/lib/libjemalloc_pic.a)
test "${#jem[@]}" = 1 && test -f "${jem[0]}"
export JEMALLOC_OVERRIDE="${jem[0]}"
export RUSTFLAGS='-C save-temps'
cargo_args=(--release --offline --locked -j 2)

case "${2:?stage required}" in
  direct)
    rustc +1.95.0 --edition=2024 --crate-type=lib --emit=obj -Copt-level=3 -Coverflow-checks=yes \
        --extern node115_orderbook="$out/anchors/release/libnode115_orderbook.rlib" \
        -L "dependency=$out/anchors/release/deps" "$p/RE-006-i3915-rodata/projections.rs" \
        -o "$out/projections.o"
    # Use the existing orderbook builds unchanged. The retained objects, including
    # allocator ABI projections, are inspected statically. No test executable runs.
    for key in spot-system-order-match fde-rebuild; do
      PYTHONPATH="$p/RE-006-node115-orderbook-$key" python3 -B - "$out/$key" <<'PY'
from pathlib import Path
import sys
import census
out = Path(sys.argv[1])
out.mkdir()
print(out.name, len(census.build(out)), "text sections")
PY
    done
    bash "$p/RE-002-node115-core-debug-partials/build.sh" "$out/names"
    RUSTFLAGS='' CARGO_TARGET_DIR="$out/tif" cargo +1.95.0 rustc "${cargo_args[@]}" \
        --manifest-path "$p/RE-006-i3915-lower-tif-json/Cargo.toml" \
        -- --emit=obj -C relocation-model=pie -C symbol-mangling-version=v0
    ;;
  writers)
    CARGO_TARGET_DIR="$out/vendors" cargo +1.95.0 build "${cargo_args[@]}" \
        --manifest-path "$p/RE-006-node115-orderbook-level-serde/harness/Cargo.toml"
    CARGO_TARGET_DIR="$out/vendors" cargo +1.95.0 build "${cargo_args[@]}" \
        --target "$cpu" --manifest-path "$p/RE-002-node115-outcome-spec-pretty/harness/Cargo.toml"
    CARGO_TARGET_DIR="$out/vendors" RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0' \
        cargo +1.95.0 build "${cargo_args[@]}" \
        --manifest-path "$p/RE-010-node115-exchange-state-serializers/harness/Cargo.toml"
    RUSTFLAGS='' PYTHONPATH="$p/RE-012-i3927-block-event-lines" python3 -B - "$out/events" <<'PY'
from pathlib import Path
import sys
import program
import compiler
out = Path(sys.argv[1])
out.mkdir()
refs = program.references(out)
probe = compiler.q.stream.prepare(out)
compiler.integer_calls(probe)
compiler.prepare(probe)
libs = compiler.libraries(out, probe, "private")
program.link(probe, libs+refs, out/"retained")
PY
    ;;
  readers)
    CARGO_TARGET_DIR="$out/vendors" cargo +1.95.0 build "${cargo_args[@]}" \
        --manifest-path "$p/RE-001-node115-vendored-p05-json-access/harness/Cargo.toml"
    CARGO_TARGET_DIR="$out/vendors" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=6 \
        cargo +1.95.0 build "${cargo_args[@]}" --target "$cpu" \
        --manifest-path "$p/RE-010-alt-action-deserializers/harness/Cargo.toml"
    RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0' CARGO_TARGET_DIR="$out/book" \
        cargo +1.95.0 rustc "${cargo_args[@]}" --target "$cpu" \
        --manifest-path "$p/RE-001-node115-untriggered-map-27ffea0/Cargo.toml" \
        --bin map_rows_bin -- -Clinker=true
    # Compiler inputs for the two Book decoders follow RE-005's exch4 model.
    # Apply its two semantic edits only to the disposable harness copy.
    patchfile=${PARTITION_PATCH:-$p/RE-005-node115-serialization-unit-partitions/state.patch}
    test "$(sha256sum "$patchfile" | cut -d ' ' -f1)" = a95a7cb4bf76ceeb503326fb335a0a190557483b2a971dc8f41d0f91eb7e46b6
    staged="$out/staged"
    mkdir -p "$staged/$p/RE-008-fam-a-order-decoders"
    ln -s "$PWD/src" "$staged/src"
    ln -s "$PWD/$p/RE-001-node115-alt-indexmap-dupkey-visitors" "$staged/$p/"
    src="$p/RE-008-fam-a-order-decoders/state"
    cp -R "$src" "$staged/$src"
    patch -s -p1 -d "$staged/$src" < "$patchfile"
    RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0' CARGO_TARGET_DIR="$out/exch4" \
        CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 cargo +1.95.0 rustc "${cargo_args[@]}" \
        --target "$cpu" --manifest-path "$staged/$src/b/Cargo.toml" \
        --features "exchange second" -- -Clinker=true
    ;;
  *) echo "expected direct, writers or readers" >&2; exit 2 ;;
esac
