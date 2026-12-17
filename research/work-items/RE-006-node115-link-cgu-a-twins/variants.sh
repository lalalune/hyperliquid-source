set -eu
: "Exploratory, MIT. Rebuilds a scratch copy of the RE-006 ws-thinlto harness with one source or profile change"
: "at a time and prints the structural diff (registers and stack offsets masked) of the best link body"
: "against the cgu_a target 0x23cd2d0 and the matched cgu_b twin 0x58df360. Needs cargo +1.95.0 and the"
: "locked harness dependencies. Usage from repo root: bash research/work-items/RE-006-node115-link-cgu-a-twins/variants.sh"
ROOT=$(pwd)
H=research/work-items/RE-006-node115-orderbook-ws-thinlto/harness
W=$(mktemp -d)
cp -r "$H" "$W/h"
DIFF="$ROOT/research/work-items/RE-006-node115-link-cgu-a-twins/diffbody.py"
run() {
  name=$1; shift
  rm -rf "$W/h" && cp -r "$H" "$W/h"
  "$@"
  (cd "$W/h" && env $ENVV RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$W/t_$name" cargo +1.95.0 build --release --target x86_64-unknown-linux-gnu --offline --locked >/dev/null 2>&1)
  for a in 0x23cd2d0 0x58df360; do
    echo "variant=$name target=$a $(python3 "$DIFF" "$W/t_$name" "$a")"
  done
}
none() { :; }
grow() { sed -i "s/E::grow(total, sz);/add_alert(total, sz);/" "$W/h/l1/src/link.rs"; }
at() { sed -i "s/E::at(i)/Some(i)/" "$W/h/l1/src/link.rs"; }
ENVV="X=1" run baseline none
ENVV="X=1" run grow_direct grow
ENVV="X=1" run at_direct at
ENVV="CARGO_PROFILE_RELEASE_LTO=false" run crate_local_thinlto none
ENVV="CARGO_PROFILE_RELEASE_OPT_LEVEL=2" run opt_level_2 none
rm -rf "$W"
