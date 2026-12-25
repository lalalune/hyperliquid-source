#!/usr/bin/env bash
# build.sh VENDOR WORK : build the four configurations; objects go to WORK/<name>/deps. Run from the repository root.
# Every module named in the list stays unpadded and shares one codegen unit; all other modules are padded.
set -euo pipefail
P=research/work-items/RE-002-i11388-hyper-unit-grouping/harness
V=$(realpath "$1"); mkdir -p "$2"; W=$(realpath "$2")
python3 $P/gen.py "$W/h" "$V"; cp "$W/h/Cargo.toml" "$W/base.toml"
one() { # name h2-units unpadded-modules
  cp "$W/base.toml" "$W/h/Cargo.toml"; python3 $P/drv.py "$W/h" "$2" "$3"
  rm -f "$W"/t/release/deps/*cons-* "$W"/t/release/deps/hl_hf_probe-*
  (cd "$W/h" && CARGO_TARGET_DIR="$W/t" CARGO_BUILD_JOBS=4 CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps --cap-lints allow" \
    cargo +1.95.0 build --release --offline 2>&1 | grep -E "^error|Finished")
  rm -rf "${W:?}/$1"; mkdir -p "$W/$1/deps"; cp "$W"/t/release/deps/*.rcgu.o "$W/$1/deps/"
}
one send-a 8 "client_client h2_client fu.fns h1_decode fu.ready oneshot tl.tls_stream to.spawn st.arc"
one connect-a 12 "st.pin client_dispatch connect_http to.socket"
one connect-b 12 "st.pin client_conn to.socket to.timeout to.chan to.clist to.pollev"
one send-b 8 "client_client h2_client fu.fns h1_encode exec fu.ready fu.fpoll"
