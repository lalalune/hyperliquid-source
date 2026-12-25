#!/usr/bin/env bash
# Build real locked probes. Save compiler objects, never run the linked probes.
set -eu -o pipefail
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true RAYON_NUM_THREADS=1
export RUSTFLAGS="-C save-temps" RUSTUP_TOOLCHAIN=1.95.0
root=$(realpath -m "${1:?new scratch path}")
packet=$(cd "$(dirname "$0")" && pwd)
pin=9eea34cf5015d8a1707e4c6096dbd29160cc1e22
mkdir "$root"
mkdir "$root/src"
export CARGO_TARGET_DIR="$root/artifacts"
git archive "$pin" -- src/node115-base research/work-items/RE-009-node115-checkpoint-home-selection research/work-items/RE-009-node115-checkpoint-listing research/work-items/RE-009-node115-checkpoint-retries research/work-items/RE-009-node115-checkpoint-savep research/work-items/RE-009-node115-checkpoint-scan-errors research/work-items/RE-009-node115-db-hub-ownership research/work-items/RE-009-node115-restore-directory-copy research/work-items/RE-009-node115-restore-mode-dispatch src/global-constants src/node115-block-handle-codec src/node115-chain-name-codec src/node115-checkpoint-discovery src/node115-db src/node115-db-hub-byte-key src/node115-indexed-artifact-variant src/node115-numeric-selector src/node115-owned-db-open src/node115-replica-end-height src/node115-reverse-path-components src/node115-spot-mark-codec src/node115-startup-admission src/node115-storage-value-decode | tar -x -C "$root/src"
cd "$root/src"
p=research/work-items/RE-009-node115
rustc -vV
cargo -V
if [[ -n "${JEMALLOC_OVERRIDE:-}" ]];then sha256sum "$JEMALLOC_OVERRIDE";fi
# These three manifests have acquired a vendored path dependency.
# Resolve in an isolated snapshot, showing the lock edits and pinning their output.
for name in checkpoint-savep checkpoint-scan-errors restore-mode-dispatch; do
    cp "$p-$name/Cargo.lock" "$root/$name.lock.before"
    cargo metadata --format-version 1 --offline --manifest-path "$p-$name/Cargo.toml" >/dev/null
    diff -u "$root/$name.lock.before" "$p-$name/Cargo.lock" || test "$?" = 1
done
sha256sum -c <<'PINS'
f719612547775cfba43f4af104c1c8049cb0bb891dbe25da6f0c47bbfb791e55  research/work-items/RE-009-node115-restore-directory-copy/Cargo.lock
5e4a98d29a42c4431fe492e9ded5f9d8e0fce3ad1fed08f024adfacc768ae7ac  research/work-items/RE-009-node115-checkpoint-listing/Cargo.lock
69122a12d0badd3e1bcfe3d7ba44402125b13d5ba647cd09e39b84d7292b5808  research/work-items/RE-009-node115-checkpoint-retries/Cargo.lock
30091fe83170858ed20bb490407b05a4a6fa79b37f65de27facbb4995a957fed  research/work-items/RE-009-node115-checkpoint-savep/Cargo.lock
d0909ae540d21f771655e7c65db455bdb43eebabf13860a20c4b0da3d37c94d9  research/work-items/RE-009-node115-checkpoint-scan-errors/Cargo.lock
5b08342725e6f291e48fd798b24227b2e93ce31ca7d13250d9cc45f2d754755f  research/work-items/RE-009-node115-restore-mode-dispatch/Cargo.lock
PINS
probe() {
    local dir=$1 binary=$2
    shift 2
    echo "$dir" "$binary"
    sha256sum "$p-$dir"/{Cargo.toml,Cargo.lock}
    cargo rustc --locked --offline --release --manifest-path "$p-$dir/Cargo.toml" --bin "$binary" "$@"
}
probe restore-directory-copy restore-words -- -Ccodegen-units=8
probe checkpoint-listing checkpoint-listing
probe checkpoint-retries checkpoint-retries --features exercise
probe checkpoint-savep save-height -- -Ccodegen-units=16
probe checkpoint-scan-errors checkpoint-scan
probe restore-mode-dispatch copy-evm -- -Ccodegen-units=16
cd "$root"
d="$root/artifacts/release/deps"
mkdir -p "$root/shared"
cd src/research/work-items/RE-009-node115-checkpoint-listing
flags=(--edition=2024 --crate-name checkpoint_listing -Copt-level=3 -Coverflow-checks=yes -Cstrip=debuginfo -Csave-temps
       -L dependency="$d" --out-dir "$root/shared" --extern anyhow="$(ls "$d"/libanyhow-*.rlib | head -1)" --extern tikv_jemallocator="$(ls "$d"/libtikv_jemallocator-*.rlib|head -1)")
RUSTC_BOOTSTRAP=checkpoint_listing rustc +1.95.0 "${flags[@]}" sorted.rs --crate-type=lib -Clinker-plugin-lto -Zshare-generics=yes
rustc +1.95.0 "${flags[@]}" main.rs --crate-type=bin -Clto=thin --extern checkpoint_listing="$root/shared/libcheckpoint_listing.rlib" -Cllvm-args=-inline-threshold=210

python3 -B "$packet/capture.py" "$root" "$root/objects.json"
sha256sum "$root/objects.json" "$packet/objects.json"
