#!/bin/bash
set -euo pipefail
elf=artifacts/node/115/hl-node
s=src/node115-staking
echo "RE-008 #3928 Linux x86-64 #115"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
sha256sum "$elf" "$s"/src/{validator_lifecycle,delegation,snapshot}.rs "$s"/tests/live_membership.rs "$s"/Cargo.lock
cargo +stable -V
rustc +stable -Vv
python3 -V
objdump --version | head -1
readelf -SW "$elf" | grep ' .text '
readelf -rW "$elf" | grep -E '^0+64e(9650|7f10|7e70) '
readelf -wf "$elf" | grep -E 'pc=0+(3c3d480|3c3a700|469b540|3cdd700|3c34fd0|3d5d540)\.\.'
# Selected instructions within the FDEs above. Preserve linked VAs and raw bytes.
extract() {
    objdump -dw -Mintel --start-address=0x"$1" --stop-address=0x"$2" "$elf" |
        sed -nE "/^ ($3):/ { s/ <.*//; s/[[:space:]]+$//; p; }"
}
extract 3c3d480 3c3f412 '3c3(d543|d548|d735|d750|e7b.|e852|e86a|e88.|e893|e8a1|e8f8|e97.|e9a7|e9af|e9bc|ec32|ec4c|ec53|ec62)'
extract 3c3a700 3c3adf5 '3c3a(720|724|861|869|871|877|890|8fe|d55|d5d|da5)'
extract 469b540 469b725 '469b(544|5e.|5f.|656|65a|68a)'
extract 3cdd700 3cddd4a '3cdd(711|807|899|89b|a3f|a43|a47|a83|aea|aef|bf2|bf6|bfa|c44|c48|c4c|c50)'
extract 3c34fd0 3c35a0e '3c35(17c|189|18f|247|43c|448|474|478|47c|480|487|48c|492|5cb|5d0|5d2|5d7)'
extract 3d5d540 3d5daa8 '3d5d(5a5|5b5|6c9|705|70a|70d|713|71e|7ba|7c2|8b.|8c2|8d0|91e)'
python3 - "$elf" <<'PY'
import sys
from pathlib import Path

elf = Path(sys.argv[1]).read_bytes()
def read(va, n):
    return elf[va-0x1000:va-0x1000+n]

# Both ring operations use stride 112, payload +24, flag +80.
writer = read(0x3cddc44,12) + read(0x3cddaef,4)
reader = read(0x3c35474,12) + read(0x3c35487,5)
def offsets(code):
    return code[3], code[11], code[15]

assert offsets(writer) == offsets(reader) == (112, 24, 80)
print("write/read", offsets(writer), offsets(reader))
for i in (3, 11, 15):
    bad = bytearray(writer)
    bad[i] ^= 1
    assert offsets(bad) != offsets(reader)
    print("rejected changed writer", offsets(bad))

# Evaluate only these two rel32 conditions on canonical operands.
for va, dest, values, rhs, expected, mutation in [
    (0x3c3548c, 0x3c355d2, [0, 1], read(0x3c35487,5)[4], [False, True], 0x85),
    (0x3d5d8c2, 0x3d5d5e0, [99, 100, 101], 100, [True, False, False], 0x86),
]:
    branch = bytearray(read(va,6))
    assert branch[0] == 15 and va+6+int.from_bytes(branch[2:], "little", signed=True) == dest
    def outcomes(op):
        return [{0x84:x==rhs, 0x85:x!=rhs, 0x82:x<rhs, 0x86:x<=rhs}[op] for x in values]
    assert outcomes(branch[1]) == expected
    branch[1] = mutation
    assert outcomes(branch[1]) != expected
    print(hex(va), "taken", expected, "rejected", branch.hex(), outcomes(branch[1]))
PY
cargo +stable test --offline --locked --manifest-path "$s/Cargo.toml" --target-dir work/w4/build 2>&1 |
    grep -E '^test (profile_changes_gate|result:)'
