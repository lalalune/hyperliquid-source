#!/usr/bin/env bash
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
d=$(cd "$1" && pwd)
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 TMPDIR="$d" RAYON_NUM_THREADS=1
export CARGO_TARGET_DIR="$d/target"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
cat >"$d/collect" <<'SH'
#!/usr/bin/env bash
set -eu
for file in "$@"; do
    case "$file" in
        *.storage_vendor_roles*.rcgu.o|*.base64-*.rcgu.o|*.rmp_serde-*.rcgu.o|*.rmp-*.rcgu.o)
            cp "$file" "$group";;
    esac
done
test -n "$(find "$group" -name '*.o' -print -quit)"
SH
chmod +x "$d/collect"
cd "$p/harness"
extra=()
if [[ "${LAYOUT:-}" = properties ]]; then extra=(--cfg properties); fi
if [[ "${LAYOUT:-}" = guards ]]; then extra=(--cfg properties --cfg guards); fi
for units in ${UNITS:-16};do
    export group="$d/cgu$units"
    mkdir "$group"
    cargo +1.95.0 --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' rustc \
       --release --offline --locked -j1 -- -Clinker="$d/collect" -Ccodegen-units="$units" --check-cfg 'cfg(properties)' --check-cfg 'cfg(guards)' "${extra[@]}"
    du -sh "$d"
done
