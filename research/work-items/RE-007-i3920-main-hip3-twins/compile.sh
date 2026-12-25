#!/bin/sh
set -eu

# Change the prediction weight in the crate that defines reserve_box.
# Other crates retain rustc's default, including the duplicate-field guards.
case " $* " in
  *" --crate-name serde_core "*) set -- "$@" "-Cllvm-args=-likely-branch-weight=$LIKELY" "-Cllvm-args=-unlikely-branch-weight=$UNLIKELY" ;;
  *" --crate-name alt_state_decode_bin "*) set -- "$@" "-Clink-arg=-Wl,-Map=$CARGO_TARGET_DIR/link.map" ;;
esac
exec "$@"
