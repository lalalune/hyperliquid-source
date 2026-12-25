#!/usr/bin/env bash
# One unmodified reader graph, one new and empty LLD ThinLTO cache per case.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
w=research/work-items
s=$w/RE-009-i3910-scan-reference
r=$w/RE-009-i3910-archive-scan
old=$w/RE-009-i3910-spec35
: "${1:?new output directory}"
mkdir "$1"
out=$(realpath "$1")
mkdir "$out/evidence"
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_TARGET_DIR RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER RUSTC_BOOTSTRAP
unset ROCKSDB_LIB_DIR SNAPPY_LIB_DIR ROCKSDB_STATIC SNAPPY_STATIC
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 RAYON_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
export RUSTUP_TOOLCHAIN=1.95.0 PYTHONDONTWRITEBYTECODE=1
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum -c --quiet "$p/inputs.sha256"
echo "inputs $(wc -l < "$p/inputs.sha256")"
rustc -Vv
cargo -V
b=$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin
"$b/rust-lld" -flavor gnu --version
"$b/opt" --version | head -n 2
g++ --version | sed -n '1p'
python3 -B -c 'import sys,numpy,capstone;print("Python",sys.version.split()[0],"numpy",numpy.__version__,"Capstone",capstone.__version__)'
PYTHONPATH="$s" python3 -B -c 'import stage,sys;stage.archive(stage.Path(sys.argv[1]))' "$out"
if [[ -z "${NATIVE_DIR:-}" ]]; then
    CARGO_PROFILE_DEV_DEBUG=0 CARGO_TARGET_DIR="$out/native" \
        cargo build -j1 --locked --offline --manifest-path src/node115-db/rocksdb-checkpoint/Cargo.toml
    files=("$out"/native/debug/build/librocksdb-sys-*/out/librocksdb.a)
    [[ ${#files[@]} == 1 && -f "${files[0]}" ]]
    NATIVE_DIR=${files[0]%/*}
fi
native=$(realpath "$NATIVE_DIR")
(cd "$native" && sha256sum lib{rocksdb,snappy}.a)
export ROCKSDB_LIB_DIR="$native" SNAPPY_LIB_DIR="$native" ROCKSDB_STATIC=1 SNAPPY_STATIC=1
mkdir -p "${RELEASE_CACHE:-$out/target}"
export CARGO_TARGET_DIR=$(realpath "${RELEASE_CACHE:-$out/target}")
cp "$old/prelink.sh" "$out/prelink"
chmod +x "$out/prelink"
export RUSTC_WRAPPER="$out/prelink" PROFILE_KEY=dce
shift
if [[ "$#" == 0 ]]; then
    set -- plain early joint keepref
fi
(
   cd "$out/tree"
   lib=src/node115-db/archive-block
   sha256sum "$lib"/{Cargo.toml,wire.rs,scan.rs,reader.rs} "$r"/{Cargo.toml,Cargo.lock,probe.rs}
   for name in "$@"; do
      echo "Compiling $name"
      d="$out/$name"
      mkdir "$d" "$d/cache"
      export PROFILE_DIR="$d"
      tune=(-Clink-arg=-Wl,--mllvm=-inline-memaccess-cost=5 -Clink-arg=-Wl,--mllvm=-inline-call-penalty=20
            -Clink-arg=-Wl,--mllvm=-inline-cold-callsite-threshold=46)
      setup='cgscc(inline,function(simplifycfg)),cgscc(argpromotion),thinlto<O2>'
      case "$name" in
          plain) passes='thinlto<O2>'; tune=() ;;
          keepref) passes='require<profile-summary>,cgscc(inline,function(simplifycfg)),thinlto<O2>' ;;
          early) passes="$setup" ;;
          joint) passes="require<profile-summary>,$setup" ;;
          *) exit 2 ;;
      esac
      touch "$lib/reader.rs"
      cargo rustc --release --offline --locked -j1 --manifest-path "$r/Cargo.toml" \
          --config profile.release.package.node115-archive-block.codegen-units=32 \
          --config profile.release.package.node115-archive-block.opt-level=3 -- \
          -Copt-level=2 -Csave-temps -Clink-arg=-Wl,--threads=1 "-Clink-arg=-Wl,-Map=$d/link.map" \
          -Clto=off -Clinker-plugin-lto -Clink-arg=-Wl,--thinlto-jobs=1 -Clink-arg=-Wl,--lto-O2 \
          -Clink-arg=-lstdc++ "${tune[@]}" -Clink-arg=-Wl,--no-relax -Clink-arg=-Wl,--mllvm=-x86-relax-relocations=false \
          -Clink-arg=-Wl,--mllvm=-trap-unreachable -Clink-arg=-Wl,--mllvm=-no-trap-after-noreturn \
          -Clink-arg=-Wl,--mllvm=-enable-merge-functions -Clink-arg=-Wl,--mllvm=-mergefunc-use-aliases \
          -Clink-arg=-Xlinker "-Clink-arg=--lto-newpm-passes=$passes" \
          "-Clink-arg=-Wl,--opt-remarks-filename,$d/inline.yaml" -Clink-arg=-Wl,--opt-remarks-passes,inline \
          "-Clink-arg=-Wl,--thinlto-cache-dir=$d/cache" > "$d/compiler.log" 2>&1 || {
              tail -20 "$d/compiler.log"; exit 1;
          }
      test -s "$d/archive.cmd" && test -s "$d/application.cmd"
      cp "$CARGO_TARGET_DIR/release/archive-scan" "$d/probe"
      (cd "$d" && sha256sum probe compiler.log link.map)
   done
)

