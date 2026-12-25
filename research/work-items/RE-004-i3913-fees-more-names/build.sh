#!/bin/bash
# build.sh OUT: compile three committed harnesses with the type names of #115. Nothing is linked or run; the objects go to OUT/{seq,content-16,json-second}.
# seq: RE-005-node115-wave20-serde-core-census. content-16: RE-002-node115-deps-wave-content, 16 codegen units.
# json-second: RE-010-alt-trading-state-json-decoders, its second feature, with the names of RE-004-i3913-fees-right-names and serde_json 1.0.152.
# Needs rustc 1.95.0 with the x86_64-unknown-linux-gnu library; offline.
set -eu
P=$(cd "$(dirname "$0")" && pwd); R=$(cd "$P/../../.." && pwd); W=$R/research/work-items; X=x86_64-unknown-linux-gnu; O=$1; T=${CARGO_TARGET_DIR:?}/names
export CARGO_INCREMENTAL=0 CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=$P/keep-objects.sh KEEP_OBJECTS=$CARGO_TARGET_DIR/kept
J=(--config "target.$X.jemalloc.rustc-link-lib=[\"jemalloc\"]" --config "target.$X.jemalloc.rustc-cfg=[\"prefixed\"]")
paths() { find "$1" -name Cargo.toml -exec sed -i '' -e "s#\"\(\.\./\)\{2,\}src/#\"$R/src/#" -e "s#\"\(\.\./\)*RE-00#\"$W/RE-00#" {} +; }
keep() {
  mkdir -p "$O/$1"
  for f in "$KEEP_OBJECTS"/*.o; do case $f in *.std-*|*.core-*|*.alloc-*|*.compiler_builtins*) ;; *) cp "$f" "$O/$1/";; esac; done
  rm -rf "$KEEP_OBJECTS" "${CARGO_TARGET_DIR:?}/$X"
}
rm -rf "$T" "$KEEP_OBJECTS"; mkdir -p "$T"
cp -R "$W/RE-005-node115-wave20-serde-core-census/harness" "$T/seq"; python3 -B "$P/names.py" seq "$T/seq/lib_sc/src/lib.rs"
(cd "$T/seq"; RUSTFLAGS="-C symbol-mangling-version=v0" cargo +1.95.0 build --release --offline --locked --target $X "${J[@]}"); keep seq
cp -R "$W/RE-002-node115-deps-wave-content" "$T/content"; python3 -B "$P/names.py" content "$T/content/src/types.rs"; paths "$T/content"
(cd "$T/content"; CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo +1.95.0 build --release --offline --locked --target $X --bin content); keep content-16
cp -R "$W/RE-010-alt-trading-state-json-decoders/harness" "$T/json"; python3 -B "$W/RE-004-i3913-fees-right-names/names.py" "$T/json/l/src/records.rs"; paths "$T/json"
find "$T/json" -name Cargo.toml -exec sed -i '' -e 's#"=1.0.154"#"=1.0.152"#' -e 's#node-runtime/vendor/serde_json-1.0.154#global-constants/vendor/serde_json-1.0.152#' {} +
(cd "$T/json"; cargo +1.95.0 build --release --offline --target $X -p alt_trading_json_decode_bin --features alt_trading_json_decode/second "${J[@]}"); keep json-second
