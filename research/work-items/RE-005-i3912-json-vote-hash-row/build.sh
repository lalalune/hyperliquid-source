#!/bin/bash
set -euo pipefail
p=research/work-items/RE-005-i3912-json-vote-hash-row
v=research/work-items/RE-005-i3912-json-vote-register
# Link a second user of the row vector in the library CGU.
sed "/^for lib in serde const_hex/i cat $p/users.rs >>\"\$out/src/decode.rs\"" "$v/build.sh" > "$1.sh"
bash "$1.sh" "$1" "$2" candidate
