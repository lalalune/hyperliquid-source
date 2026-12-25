#!/bin/bash
# build.sh OUT: compile the decoder harness of RE-010-alt-trading-state-json-decoders with the type names of #115 and serde_json 1.0.152.
# Nothing is linked or run; the object files go to OUT/types152. Needs rustc 1.95.0 with the x86_64-unknown-linux-gnu library; offline.
set -eu
P=$(cd "$(dirname "$0")" && pwd); R=$(cd "$P/../../.." && pwd); X=x86_64-unknown-linux-gnu; O=$1; T=${CARGO_TARGET_DIR:?}/names
export CARGO_INCREMENTAL=0 CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=$P/keep-objects.sh KEEP_OBJECTS=$CARGO_TARGET_DIR/kept
rm -rf "$T" "$KEEP_OBJECTS"; cp -R "$R/research/work-items/RE-010-alt-trading-state-json-decoders/harness" "$T"
python3 -B "$P/names.py" "$T/l/src/records.rs"
for f in $(find "$T" -name Cargo.toml); do
  sed -i '' -e "s#\"\(\.\./\)*src/#\"$R/src/#" -e "s#\"\(\.\./\)*RE-001#\"$R/research/work-items/RE-001#" \
    -e 's#"=1.0.154"#"=1.0.152"#' -e 's#node-runtime/vendor/serde_json-1.0.154#global-constants/vendor/serde_json-1.0.152#' "$f"
done
cd "$T"; cargo +1.95.0 build --release --offline --target $X -p alt_trading_json_decode_bin \
  --config "target.$X.jemalloc.rustc-link-lib=[\"jemalloc\"]" --config "target.$X.jemalloc.rustc-cfg=[\"prefixed\"]"
mkdir -p "$O/types152"
for f in "$KEEP_OBJECTS"/*.o; do case $f in *.std-*|*.core-*|*.alloc-*|*.compiler_builtins*) ;; *) cp "$f" "$O/types152/";; esac; done
