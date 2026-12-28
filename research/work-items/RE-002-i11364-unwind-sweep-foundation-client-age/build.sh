#!/usr/bin/env bash
# RE-001 #3906 / RE-002 #11364. Never link or execute a probe.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
packet=research/work-items/RE-002-i11364-unwind-sweep-foundation-client-age
prior=research/work-items/RE-001-i3906-foundation
mkdir -p work
root=$(mktemp -d "$PWD/work/foundation-age.XXXXXXXX")
echo "$root"
bash "$prior-client-monitor/build.sh" | tee "$root/monitor.log"
ln -s "$(head -1 "$root/monitor.log")/bound/target" "$root/client"
export CARGO_HOME="$root/empty" CARGO_INCREMENTAL=0
mkdir "$CARGO_HOME"
compile() {
    local wave=$1 directory=$2
    shift 2
    cargo +1.95.0 rustc -q --release --offline --locked -j4 --target=x86_64-unknown-linux-gnu \
        --manifest-path "$prior-dec24-wave$wave/harness/Cargo.toml" --target-dir "$root/$directory" \
        -- -Csave-temps -Clinker=true "$@"
}
compile 12 age16
compile 21 index16
compile 21 index2 -Ccodegen-units=2
python3 -B "$packet/replay.py" --objects "$root" "$@"
