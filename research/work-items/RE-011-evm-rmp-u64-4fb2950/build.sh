#!/usr/bin/env bash
set -eu
Q=research/work-items/RE-011-evm-rmp-wide-4f00770
sed 's/^    \/    fn serialize<\/i.*/    \/    fn serialize<\/i\\    #[inline(never)]/
     s/codegen-units=8/codegen-units=4/' "$Q/build.sh" > "$2.sh"
bash "$2.sh" "$1" "$2" vec
