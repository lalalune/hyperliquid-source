#!/usr/bin/env bash
# From the root, in a fresh ignored working directory. Inspect the links offline.
set -euo pipefail
p=$(realpath "$(dirname "$0")")
out=${1:?path of new work directory}
mkdir "$out"
out=$(realpath "$out")
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
export RAYON_NUM_THREADS=1 RUSTUP_TOOLCHAIN=1.95.0
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
export CARGO_TARGET_DIR="$out/target"
rustc -Vv
cargo -V
"$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld" -flavor gnu --version
sha256sum "$p"/{Cargo.toml,Cargo.lock,probe.rs}
sha256sum src/node115-base/src/{build_mode,registration,registration/token,runtime_utils}.rs \
    src/node115-db/src/{db_home/publish,owned_db_home/directory}.rs
for profile in selected defaults system portable; do
    echo "Build $profile"
    d="$out/$profile"
    mkdir "$d"
    features=node,jemalloc
    flags=(-Cllvm-args=-import-instr-limit=190
           -Cllvm-args=-funcspec-min-codesize-savings=0
           -Cllvm-args=-funcspec-min-latency-savings=0
           -Cllvm-args=-funcspec-min-function-size=250)
    case "$profile" in
        selected) flags+=(-Csave-temps) ;;
        defaults) flags=() ;;
        system) features=node ;;
        portable) features=jemalloc ;;
    esac
    args=(cargo rustc -j1 --offline --locked --release --manifest-path "$p/Cargo.toml"
          --features "$features" --config profile.release.package.node115-base.codegen-units=2 --
          -Clink-arg=-Wl,--threads=1 -Clink-arg=-Wl,--emit-relocs
          "-Clink-arg=-Wl,-Map=$d/link.map" "${flags[@]}")
    printf '%q ' "${args[@]}"
    echo
    "${args[@]}" >"$d/build.log" 2>&1 || { tail -24 "$d/build.log"; exit 1; }
    cp "$CARGO_TARGET_DIR/release/storage-registration-link" "$d/probe"
    (cd "$d" && sha256sum probe link.map build.log)
    nm -SC "$d/probe" | grep -E 'base::registration::(Registration::strict|Registration as|NAMES)|OwnedDbDir::new$|Arc<T,A>::drop_slow$|build_mode::(from_env|cached_arguments)'
done
