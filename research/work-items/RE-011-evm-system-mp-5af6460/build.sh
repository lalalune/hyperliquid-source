#!/usr/bin/env bash
set -eu
here=$(cd "$(dirname "$0")" && pwd)
base=research/work-items/RE-011-evm-eip2930-5b5faa0/build.sh
# Apply the record change to the prepared local modules before rustc.
export SYSTEM_TX_PACKET=$here
sed '/^rustc /i patch -d "$out/src" -p1 < "$SYSTEM_TX_PACKET/system.patch"\nif [[ ${SYSTEM_TX_MODE:-} = renamed ]]; then\n    sed -i "s/pub receipt: Option<Receipt>/#[serde(rename = \\"receipX\\")] pub receipt: Option<Receipt>/" "$out/src/evm_ser_wire.rs"\nfi' "$base" > "$2.sh"
SYSTEM_TX_MODE=${3:-} bash "$2.sh" "$1" "$2"
