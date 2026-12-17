#!/bin/bash
set -eo pipefail
d=$(dirname "$0")
readelf -v | head -1
readelf -WS artifacts/node/115/hl-node | grep -E ' \.rodata | \.text '
readelf -wf artifacts/node/115/hl-node | grep -E 'pc=000000000(2a80cb0|2d36860)\.\.'
sha256sum src/node115-spot-scalar-conversions/{src/lib.rs,Cargo.lock}
bash "$d/build.sh"
bash "$d/../../RE-004-node115-spot-amount-caller/unsigned-scale/replay.sh" | grep -E 'matched binary64|test result'
