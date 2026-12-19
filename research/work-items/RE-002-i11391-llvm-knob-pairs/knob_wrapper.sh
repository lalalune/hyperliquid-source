#!/bin/bash
# RE-002 #11391: RUSTC_WRAPPER that appends $KNOB_FLAGS to the rustc invocation of crate $KNOB_CRATE only.
# Cargo calls it as `knob_wrapper.sh <rustc> <args...>`. Every other invocation passes through unchanged.
rustc=$1; shift
name=
prev=
for a in "$@"; do
    if [ "$prev" = --crate-name ]; then name=$a; fi
    prev=$a
done
if [ -n "${KNOB_CRATE:-}" ] && [ "$name" = "$KNOB_CRATE" ]; then
    exec "$rustc" "$@" $KNOB_FLAGS
fi
exec "$rustc" "$@"
