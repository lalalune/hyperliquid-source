#!/usr/bin/env bash
# RE-009 #3910. Run in a Linux x86-64 checkout. Inspect objects only.
set -euo pipefail
root=$PWD
packet=$(cd "$(dirname "$0")" && pwd)
mkdir "${1:?supply a fresh directory under work/}"
out=$(cd "$1" && pwd)
mkdir -p "$out"/{tokio,lib,decoded/16,clean,pointed,linked,pt1}
r=research/work-items
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
unset CARGO_ENCODED_RUSTFLAGS RUSTFLAGS ROCKSDB_LIB_DIR SNAPPY_LIB_DIR ROCKSDB_STATIC SNAPPY_STATIC
rustc +1.95.0 -Vv


# The forwarder probe is the existing layout, now retained by a Vec<Event>
# caller. The caller supplies a following FDE in the same compiler section.
RUSTFLAGS="" cargo +1.95.0 build --locked --offline -j1 --release \
    --manifest-path "$r/RE-004-node115-schedule-request/Cargo.toml" --target-dir "$out/forward-deps"
chrono=("$out"/forward-deps/release/deps/libchrono-*.rlib)
[[ ${#chrono[@]} == 1 ]]
sed -e 's/\[u64; 32\]/[u64; 22]/g;s/sink: \[0; 32\]/sink: [0; 22]/' \
    -e '/assert_eq!(size_of::<Event>/i\        assert_eq!(size_of::<State>(), 920);' \
    -e '/^fn main() {/a\    black_box(route_batch as fn(\&mut State, Vec<Event>));' \
    "$r/RE-004-event-route-115/forward.rs" >"$out/batch.rs"
cat >>"$out/batch.rs" <<'RS'
#[unsafe(no_mangle)]
pub fn route_batch(state: &mut State, events: Vec<Event>) {
    for event in events {
        route(state, event);
    }
}
RS
mkdir "$out/forward"
rustc +1.95.0 --edition=2024 --crate-name route -Copt-level=3 -Coverflow-checks=yes \
    -Ccodegen-units=16 -L "dependency=$out/forward-deps/release/deps" --extern "chrono=${chrono[0]}" \
    -Clto=thin -Cllvm-args=-threads=1 -Csave-temps -Cembed-bitcode=yes \
    --out-dir "$out/forward" "$out/batch.rs"

# Keep the prior serializer recipe's limited import probe. Stop before
# compiling or running its tests. It expects a relative path below the root.
lookup=$r/RE-009-i3910-archive-lookup-writer
sed -e 's/-j5/-j1/' -e 's/for cfg in limited default/for cfg in limited/' \
    -e '/^rustc .*--test /,$d' -e "s|^src=.*|src=$lookup|" "$lookup/build.sh" >"$out/lookup.sh"
bash "$out/lookup.sh" "$(realpath --relative-to="$root" "$out/lookup")"

# These flags select the task-failure and RPC index specializations.
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$out/join-build" cargo +1.95.0 rustc \
    -j1 --release --locked --offline --manifest-path "$r/RE-009-node115-archive-join-error/Cargo.toml" \
    --bin task-failure -- -Ccodegen-units=8 -Cllvm-args=-inline-cold-callsite-threshold=100
cp "$out"/join-build/release/deps/lib{tokio,pin_project_lite}-*.rlib "$out/tokio/"
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$out/join-build" cargo +1.95.0 build \
    -j1 --release --locked --offline --manifest-path "$r/RE-009-node115-db-router-callers/Cargo.toml"
(
    cd "$r/RE-009-i3910-route-release-shape/harness"
    CARGO_TARGET_DIR="$out/route-build" RUSTFLAGS="-C save-temps -C codegen-units=16" \
        cargo +1.95.0 build -j1 --release --locked --offline
)

# The stored decoder is a separate bin. It uses the bytes 1.11.1 pair harness.
cargo +1.95.0 build -j1 --release --locked --offline \
    --manifest-path "$r/RE-009-i3910-archive-pair-drop/Cargo.toml" --target-dir "$out/decoder-deps"
decode=$out/decoder-deps/release/deps
rustc +1.95.0 --edition=2018 --crate-type=rlib --crate-name base64 \
    -Copt-level=3 -Coverflow-checks=yes --cfg 'feature="std"' --cfg 'feature="alloc"' \
    --cap-lints allow src/node115-db/vendor/base64-0.20.0/src/lib.rs -o "$out/decoded/libbase64.rlib"
rustc +1.95.0 --edition=2024 --crate-name archive_errors -Copt-level=3 \
    -Coverflow-checks=yes -Ccodegen-units=16 -L "dependency=$decode" \
    --extern "node115_archive_block=$(echo "$decode"/libnode115_archive_block-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$decode"/libtikv_jemallocator-*.rlib)" \
    --extern base64="$out/decoded/libbase64.rlib" --emit=obj --out-dir "$out/decoded/16" \
    "$r/RE-009-node115-stored-archive-errors/probe.rs"

# Copy only the point-reader crate and archive-scan manifest. Preserve the
# checkout and all imported evidence. This isolates the native dependency graph.
ar rcs "$out/lib/librocksdb.a"
ar rcs "$out/lib/libsnappy.a"
tree=$out/tree
scan=$r/RE-009-i3910-archive-scan
block=src/node115-db/archive-block
mkdir -p "$tree/$scan" "$tree/$block"
for entry in "$root"/src/*; do
    if [[ ${entry##*/} != node115-db ]]; then ln -s "$entry" "$tree/src/"; fi
done
for entry in "$root"/src/node115-db/*; do
    if [[ ${entry##*/} != archive-block ]]; then ln -s "$entry" "$tree/src/node115-db/"; fi
done
cp -r "$block"/{Cargo.toml,Cargo.lock,*.rs,tests} "$tree/$block/"
cp "$scan"/{Cargo.toml,Cargo.lock,probe.rs} "$tree/$scan/"
patch --batch --fuzz=0 -d "$tree" -p1 < "$r/RE-009-node115-point-reader-shape/point-match.patch"
sed -i 's|net-utils/vendor/bytes-1.12.2|node115-l1-block-number-precompile/vendor/bytes-1.11.1|' \
    "$tree/$scan/Cargo.toml"
sed -i '/^name = "bytes"$/,+1 s/^version = "1.12.2"/version = "1.11.1"/
    /^name = "node115-archive-block"$/,/^]$/ { /^ "alloy-serde",$/a\ "anyhow",
    }' "$tree/$scan/Cargo.lock"
echo "43fd5586dae3bc635473de57a7658eb826fa0ea248019d17fede40bd7fac39a2  $tree/$scan/Cargo.lock" | sha256sum -c -
if [[ -z ${NATIVE_DEPS:-} ]]; then
    # Link-only fixtures. Empty native archives are adequate because all
    # results below come from rustc CGUs. Never execute these artifacts.
    (
        cd "$tree"
        export ROCKSDB_LIB_DIR="$out/lib" SNAPPY_LIB_DIR="$out/lib" ROCKSDB_STATIC=1 SNAPPY_STATIC=1
        export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
        cargo +1.95.0 build -j1 --offline --locked --release --manifest-path "$scan/Cargo.toml" \
            --target-dir "$out/native-target"
    )
    NATIVE_DEPS=$out/native-target/release/deps
fi
d=$(cd "$NATIVE_DEPS" && pwd)
# Where host proc-macros also use serde, select its target build.
deps=()
dependencies() {
    local x f id
    local -a files
    for x in "$@"; do
        files=("$d/lib$x"-*.rlib)
        if [[ $x == serde && ${#files[@]} -gt 1 ]]; then
            for f in "${files[@]}"; do
                id=${f##*/lib}
                if python3 -c 'import json, sys
sys.exit("derive" not in json.loads(json.load(open(sys.argv[1]))["features"]))' \
                    "$d/../.fingerprint/${id%.rlib}/lib-serde.json"; then
                    files=("$f")
                    break
                fi
            done
        fi
        [[ ${#files[@]} == 1 && -e ${files[0]} ]]
        deps+=(--extern "$x=${files[0]}")
    done
}

flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -L "dependency=$d"
       -Cembed-bitcode=yes -Ccodegen-units=16)
for variant in clean pointed; do
    deps=()
    src=$block/lib.rs
    if [[ $variant == pointed ]]; then
        dependencies anyhow
        src=$tree/$block/lib.rs
    fi
    dependencies alloy_consensus alloy_eips alloy_primitives alloy_serde base64 \
        node115_base node115_db node115_rocksdb_checkpoint once_cell rmp_serde serde
    rustc +1.95.0 "${flags[@]}" --crate-type rlib --crate-name node115_archive_block \
        --cfg 'feature="native"' "${deps[@]}" --out-dir "$out/$variant" "$src"
    deps=()
    dependencies anyhow node115_db node115_rocksdb_checkpoint alloy_consensus \
        alloy_primitives tikv_jemallocator
    deps+=(--extern "node115_archive_block=$out/$variant/libnode115_archive_block.rlib")
    if [[ $variant == clean ]]; then
        deps+=(--extern "tokio=$(echo "$out"/tokio/libtokio-*.rlib)")
        crate=block_join
        probe=archive-joins
        dest=linked
    else
        crate=archive_admission
        probe=archive-admission
        dest=pt1
    fi
    rustc +1.95.0 "${flags[@]}" --crate-name "$crate" -L "dependency=$out/tokio" \
        -L "native=$out/lib" "${deps[@]}" -Csave-temps --out-dir "$out/$dest" \
        -Clto=thin -Clink-arg=-Wl,--unresolved-symbols=ignore-all \
        "$r/RE-009-node115-$probe/probe.rs"
done
python3 -B "$packet/objects.py" "$out"
python3 -B "$packet/verify.py"
