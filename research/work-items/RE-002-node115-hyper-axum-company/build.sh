# Usage: bash build.sh OUT [SEED...]. Two independent builds of every generated program, objects under OUT/<run>-s<seed>.
set -eu
p=$(cd "$(dirname "$0")" && pwd); out=$1; shift
mkdir -p "$out"; out=$(cd "$out" && pwd)
seeds=${*:-$(python3 -c "import json;print(*json.load(open('$p/packet.json'))['seeds'])")}
export RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0
for run in first second; do
    h=$out/$run/harness; bash "$p/harness/setup.sh" "$h"; cd "$h"
    for s in $seeds; do
        n=$(python3 "$p/harness/gen.py" "$s" src | python3 -c 'import json,sys;print(json.load(sys.stdin)["cgu"])')
        rm -f "$out/$run"/target/release/deps/h3probe*
        cargo +1.95.0 build -q -j "${JOBS:-5}" --release --offline --locked --target-dir "$out/$run/target" \
            --config "profile.release.package.h3probe.codegen-units=$n" 2> "$out/$run/build.log"
        rm -rf "$out/$run-s$s"; mkdir "$out/$run-s$s"
        cp "$out/$run"/target/release/deps/h3probe*.rcgu.o "$out/$run-s$s/"
    done
done
