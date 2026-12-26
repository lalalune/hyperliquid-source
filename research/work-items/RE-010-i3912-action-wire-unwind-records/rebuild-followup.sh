#!/usr/bin/env bash
# Build from a clean, disposable worktree at e992f99cc2eb9860aee38629ffe98e6a337a196e.
# Invoke by absolute path from a checkout containing the follow-up packet.
# Use an empty work/ and the local Cargo cache. No node or harness execution.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
items=research/work-items
new=$(dirname "$p")
out=$PWD/work
t=x86_64-unknown-linux-gnu
decoder=src/node115-alt-trading-action-deserialize
harness=$items/RE-010-alt-action-deserializers/harness
export CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=3
mkdir -p "$out"
test "$(git rev-parse HEAD)" = e992f99cc2eb9860aee38629ffe98e6a337a196e

# Use the source revision that produced each measurement. Other crates stay pinned.
stage_decoder() {
    local stage=$1 rev=$2 input=$3 s
    mkdir -p "$stage"
    git archive "$rev" "$decoder" "$input" | tar -xf - -C "$stage"
    for s in src/* "$items/RE-012-node115-tuple-line-writers"; do
        [[ -e "$stage/$s" ]] || ln -s "$PWD/$s" "$stage/$s"
    done
}

stage_decoder "$out/dec-src" 003754555d9261dff012fd505891950014fccee1 "$items/RE-005-i3912-decoders-unit-layouts/full"
(
    fixed=/tmp/node115-re005-i3912-decoders
    ln -sT "$out/dec-src" "$fixed"
    trap 'unlink "$fixed"' EXIT
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=2 RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
        --target-dir "$out/full2" --target "$t" --release --locked --offline \
        --manifest-path "$fixed/$items/RE-005-i3912-decoders-unit-layouts/full/Cargo.toml"
)
mkdir "$out/env"
python3 - "$new/RE-005-i3912-envelope-neighbors/payload/envelope.elf.hex" <<'PY'
from pathlib import Path
import sys
Path("work/env/envelope.o").write_bytes(bytes.fromhex(Path(sys.argv[1]).read_text()))
PY
bash "$p/share-siblings.sh" "$out/shares-repeat"
bash "$new/RE-005-i3912-hip3-local-clone/build.sh" hiplocal

CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j2 \
    --target-dir work/deps16 --target "$t" --offline --locked --release \
    --manifest-path "$harness/Cargo.toml" --bin alt-action-harness
stage_decoder "$out/drop-src" 3551548163e2a6ccc45d45fabf86cd7167f8e84c "$harness"
stage_decoder "$out/buffered-src" 249cdb886537d6e385eb0e99169e5740fc1e0c97 "$harness"
(
    cd "$out/drop-src"
    bash "$out/../$items/RE-005-i3912-action-drop-units-3/build.sh" "$out/drop-old" "$out/deps16" 6
)
# Reuse the 16-unit dependencies instead of rebuilding them with a path remap.
sed '/^if \[\[ \$mode == base/,/^fi$/d' "$items/RE-005-i3912-buffered-actions/build.sh" |
    (cd "$out/buffered-src"; bash -s -- "$out/buffered-old" "$out/deps16")

# The original signer build writes two copies. Only the first set of input rlibs is required.
sed -e 's/for i in 1 2/for i in 1/' -e '/^    "\${rust\[@\]}" -Clto/,$d' \
    "$items/RE-010-node115-action-signer-entry/build.sh" > "$out/signer.sh"
echo done >> "$out/signer.sh"
bash "$out/signer.sh"
sed -e 's/for i in 1 2/for i in 1/' -e '/# A second/,$d' \
    "$items/RE-010-node115-action-struct-hash/build.sh" > "$out/struct.sh"
echo done >> "$out/struct.sh"
bash "$out/struct.sh"

# The old zero-context Token addition targeted EOF. types.rs has grown since that patch.
(
    here=$new/RE-005-i3912-validator-vote-json-siblings
    out=work/prettyvote2
    sed '/^export CARGO_TARGET_DIR=/,$d' "$items/RE-005-vote-cleanup-50cd9b0/build.sh" | bash -s -- "$out"
    sed '/^--- a\/action\/src\/types.rs/,$d' "$new/RE-005-i3912-validator-vote-json/model.patch" |
        patch --fuzz=0 -p1 -s -d "$out"
    printf '\n#[derive(Serialize)]\npub struct Token(pub u64);\n' >> "$out/action/src/types.rs"
    patch --fuzz=0 -p1 -s -d "$out" < "$here/register.patch"
    source <(sed -n '/^printf .*deps_only.rs/,$p' "$here/build.sh" | sed '/^python3 -B .*replay/d')
)

direct=$items/RE-010-i3912-direct-action-decoders/harness
stage_decoder "$out/rematch8base" 21e47a6a927ba2766803561c79700783c85eb383 "$direct"
(
    export CARGO_TARGET_DIR="$out/rematch8base/t" RUSTFLAGS="-C save-temps --cap-lints allow"
    export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=8 CARGO_PROFILE_RELEASE_LTO=thin
    export CARGO_PROFILE_RELEASE_OPT_LEVEL=3 CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_DEBUG=0
    cd "$out/rematch8base/$direct"
    cargo +1.95.0 --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-link-lib=[]' rustc \
        --release --offline --locked --target "$t" -j2 --bin direct_all -- -Clinker=true
)
python3 -B "$p/followup.py" --objects "$out"
