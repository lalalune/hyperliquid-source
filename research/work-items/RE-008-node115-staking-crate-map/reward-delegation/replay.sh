#!/bin/bash
set -euo pipefail
B=artifacts/node/115/hl-node
C=src/node115-staking
echo 'RE-008 #3928 Linux x86-64 #115'
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $B" | sha256sum -c -
sha256sum "$B" "$C"/{src/rewards.rs,tests/reward_delegation.rs,Cargo.lock}
cargo +stable -V
rustc +stable -V
python3 -V
objdump --version | sed -n '1p'
readelf -SW "$B" | grep ' .text '
readelf -rW "$B" | grep -E '^0+(64e7e70|64dfb50) '
extract() {
    read -r start end rest < <(grep "^0x$1[[:space:]]" work/index/node-115-fde.tsv)
    echo "$start $end"
    objdump -dw -Mintel --start-address="$start" --stop-address="$end" "$B" |
        sed -nE "/^ ($2):/ {s/ <.*//;s/[[:space:]]+$//;p;}"
}
extract 422abf0 '422(ae29|b25.|b263|b279|b28a|b64.|b658|b671|b682|bcda|bcde|bce2|bce5|bcf5|bcfe|bd0.|bd14)'
extract 3c37ae0 '3c37(af.|b05|b0f|b35|b38|b41|b48|b4e|b8.|b9.|ba.|bb.|bc.|bd.|be.|d5f|d78|d7d|d82|e4b|e4f|e7f|e87|ec5|ecd)|3c381(4e|5.|6.|7.|8.|9.|a.|b.|c.|d.|e.|f.)|3c382(6f|74|79|87|8d|9.|a.|c.|d.)'
extract 45539a0 '45539(e2|ef|fa|fe)|4553a(02|07|09|18)'
extract 3f174c0 '3f17(4c7|4cb|4d5|4fa|50e|520|5a3|5a7|5fd|601|604)'
extract 3c34fd0 '3c34(fe9|fed|ff7)|3c35(003|017|020|028|02c|052|158|163|172|168|16c|17c|189|487|492|57b|587|5c.|5d.|862|869|86f|950|988)'
extract 3d5d540 '3d5d(705|70d|7ba|7c2|8bb|8c2|8d0|91e)'
extract 3c3d480 '3c3(d911|d91d|d9d7|d9df|e5ba|e5d7|ec32|ec4c|ec53|ee29|ee32|ee43|ee59)'
python3 - "$B" <<'PY'
from pathlib import Path
import sys
data = Path(sys.argv[1]).read_bytes()
for va, opcode, dest in [
    (0x422bd14, 'e8', 0x3c37ae0),
    (0x3c37ba0, '0f84', 0x3c382ab),
    (0x3c3816f, '0f82', 0x3c3827e),
    (0x3c381ef, 'ff15', 0x64e7e70),
    (0x3c381ff, '0f84', 0x3c37b80),
    (0x3c38279, 'e9', 0x3c37b80),
    (0x3c35189, '0f85', 0x3c35492),
    (0x3d5d8c2, '0f82', 0x3d5d5e0),
]:
    prefix = bytes.fromhex(opcode)
    n = len(prefix) + 4
    raw = bytearray(data[va-4096:va-4096+n])
    def matches():
        return raw.startswith(prefix) and va+n+int.from_bytes(raw[-4:], 'little', signed=True) == dest
    assert matches()
    raw[-1] ^= 1
    assert not matches()
    print(hex(va), hex(dest), 'matched, changed displacement rejected')
PY
cargo +stable test --locked --offline --manifest-path "$C/Cargo.toml" --target-dir work/w4-restore/build --test reward_delegation -- --test-threads=1
cargo +stable test --locked --offline --manifest-path "$C/Cargo.toml" --target-dir work/w4-restore/build 2>&1 |
    grep '^test result:'
