#!/usr/bin/env bash
set -euo pipefail
d=research/work-items/RE-005-i3912-eip712-struct-hash-bytes
TYPED_SRC=$d/typed.rs bash research/work-items/RE-005-i3912-eip712-struct-hash-fields/build.sh "${1:-work/i3912/eip712-struct-hash-bytes-build}"
