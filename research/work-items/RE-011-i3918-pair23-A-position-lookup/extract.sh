#!/bin/bash
set -euo pipefail
target=artifacts/node/115/hl-node
printf 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  %s\n' "$target" | sha256sum -c -
echo 'RE-011-i3918-pair23-A-position-lookup • static Linux x86-64 node #115'
sha256sum "$target"
objdump --version | sed -n '1p'
readelf --version | sed -n '1p'
readelf -wf "$target" | grep -E 'pc=0+(38e1060|38e41f0|38bebf0|3ee6740|42051d0|420adb0|4716be0|44e9f40|3c43150|455cb20|4556c50|4717440|38dfb50)\.'
readelf -rW "$target" | grep -E '^0+(646e4f8|646e518|64e7b48|64e6dc0|64fda80|64fb8f0) '
for r in 38e139a:38e139f 38e44d2:38e44d7 38bec7f:38becd5 38bedde:38bedfb 4716be0:4716cb6 4717440:47174b9 3ee6740:3ee687c 44e9f40:44e9f8d 42051d0:420536a 455cb20:455cc3c 420adb0:420af49 3c43150:3c432f4 4556c50:4556d6b 38dfb84:38dfbec 38dfc27:38dfcb2 38dfd0f:38dfd3b; do
  objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$target" |
    sed -nE '/^ +[0-9a-f]+:/s/( <.*)?[[:space:]]*$//p'
done
