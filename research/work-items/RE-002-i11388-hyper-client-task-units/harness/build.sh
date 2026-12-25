#!/usr/bin/env bash
# build.sh VENDOR WORK : build the three configurations; objects go to WORK/<name>/deps. Run from the repository root.
# The modules named in a list share one codegen unit; all other modules are padded.
set -euo pipefail
P=$PWD/research/work-items/RE-002-i11388-hyper-client-task-units/harness
V=$(realpath "$1"); mkdir -p "$2"; W=$(realpath "$2")
python3 $P/gen.py "$W/h" "$V"; cp "$W/h/Cargo.toml" "$W/base.toml"
one() { # name own|up unpadded-modules
  cp "$W/base.toml" "$W/h/Cargo.toml"; python3 $P/drv.py "$W/h" "$2" "$3"
  rm -f "$W"/t/release/deps/*cons-* "$W"/t/release/deps/hl_hf_probe-*
  (cd "$W/h" && RUSTC_WRAPPER=$P/rustc_metadata.py CARGO_TARGET_DIR="$W/t" CARGO_BUILD_JOBS=4 CARGO_INCREMENTAL=0 \
    RUSTFLAGS="-C save-temps --cap-lints allow" cargo +1.95.0 build --release --offline 2>&1 | grep -E "^error|Finished")
  rm -rf "${W:?}/$1"; mkdir -p "$W/$1/deps"; cp "$W"/t/release/deps/*.rcgu.o "$W/$1/deps/"
}
one poll-loop own "h1_conn h1_dispatch h2_mod h2.send h2.store ht.ext ht.req to.chan to.clist os.bio fu.fpoll"
one client-task own "client_client h2_client fu.fns h1_encode exec fu.ready / user=4"
one idle-task up "client_pool fu.select st.vec / user=4"
