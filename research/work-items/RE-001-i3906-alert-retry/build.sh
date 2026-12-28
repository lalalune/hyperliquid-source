#!/usr/bin/env bash
# Compile the old stand-ins with the base retry implementation. Only the
# isolated clock tests run. They have no HTTP dependency.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
here=$(realpath "$(dirname "$0")")
probe="$here/../RE-001-node115-foundation-slack-alert-futures/harness"
mkdir -p work
out=$(mktemp -d "${1:-$PWD/work}/retry.XXXXXXXX")
echo "$out"
export CARGO_INCREMENTAL=0
for mode in compare clock; do
    mkdir "$out/$mode"
    cp src/node115-base/src/alert_retry.rs "$out/$mode/"
done
python3 - "$probe/src/main.rs" "$out/compare/main.rs" <<'PY'
from pathlib import Path
import sys

src = Path(sys.argv[1]).read_text()
src = src[:src.index('pub async fn sleep(')] + 'mod alert_retry;\n' + src[src.index('pub async fn alert('):]
src = src[:src.index('    sleep_retry(')] + '''    alert_retry::retry_alert(|| post(&token, &body, &client)).await
}
''' + src[src.index('/// The future dropped'):]
Path(sys.argv[2]).write_text(src)
PY
mkdir "$out/object-only"
for features in multi-thread multi-thread,tokio/test-util; do
    export CARGO_TARGET_DIR="$out/$features"
    cargo +1.95.0 build --release --locked --offline -j4 --manifest-path "$probe/Cargo.toml" --features "$features"
    dep="$CARGO_TARGET_DIR/release/deps"
    flags=(--edition=2024 -Coverflow-checks=yes -Ldependency="$dep")
    for lib in anyhow tokio serde_json tikv_jemallocator; do
        libs=("$dep"/lib"$lib"-*.rlib)
        [[ ${#libs[@]} = 1 && -f "${libs[0]}" ]]
        flags+=(--extern "$lib=${libs[0]}")
    done
    if [[ "$features" == multi-thread ]]; then
        flags+=(-Copt-level=3 --crate-name slack_alert_futures -Clto=thin -Ccodegen-units=16)
        rustc +1.95.0 "${flags[@]}" --emit=obj --out-dir "$out/object-only" "$out/compare/main.rs"
        rustc +1.95.0 "${flags[@]}" -Csave-temps -Clinker=true --out-dir "$out/compare" "$out/compare/main.rs"
    else
        cp "$here/clock.rs" "$out/clock/"
        rustc +1.95.0 "${flags[@]}" -Copt-level=2 --test "$out/clock/clock.rs" -o "$out/clock/tests"
        "$out/clock/tests" --nocapture --test-threads=1
    fi
done
python3 -B "$here/replay.py" --objects "$out"
