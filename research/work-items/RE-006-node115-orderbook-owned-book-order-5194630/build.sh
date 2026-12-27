#!/bin/sh
# build.sh OUT: compile the harness and keep the post-ThinLTO objects in OUT/x86_64-unknown-linux-gnu/release/deps (nothing is linked or run)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"; out=$(cd "$1" && pwd)
cfg=
for c in n_abs2 n_bridge n_cstk n_dex n_msc n_ptwap n_ust n_vault n_vtg o_bridge o_cls o_dex o_locus o_pbook o_perp o_prio o_props o_ptwap \
  o_scales o_spot ootbook sidemod timebook volmod w_book w_side w_tif w_trackers; do cfg="$cfg --cfg=$c"; done
cd "$here/harness"
CARGO_TARGET_DIR="$out" cargo +1.95.0 rustc --release --locked --offline --target x86_64-unknown-linux-gnu -- -Csave-temps -Clinker=true -Awarnings $cfg
rm -f "$out"/x86_64-unknown-linux-gnu/release/deps/*.bc
