#!/bin/bash
set -euo pipefail
elf=artifacts/node/115/hl-node
s=src/node115-staking
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
sha256sum "$elf" "$s"/src/{jailing,validator_lifecycle}.rs "$s"/tests/manual_unjail.rs "$s"/Cargo.lock
rustc -V
cargo -V
objdump --version | head -1
readelf -wf "$elf" | grep -E 'pc=0+(3c3c260|3c3d480|3c36ba0|3c35a10|451d7f0|3dbb170|3ced0f0|3cd6600|3f1a400|3f1a470|3f19e60|3f1a610)\.\.'
readelf -rW "$elf" | grep -E '^0+(64e5be8|64e7e88) '
dump() {
    objdump -Mintel -dw --start-address=0x$1 --stop-address=0x$2 "$elf" | sed -nE '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
}
dump 3c3d480 3c3f412 | grep -E 'call.*(3c35a10|3c36ba0)|3c3f01e:|3c3e9d2:'
dump 3c36ba0 3c374dd | grep -E 'r14\+0x(180|1e8)'
dump 3c35a10 3c35fdb | grep -E 'r12\+0x180'
dump 451d7f0 451d999 | grep 'call.*3dbb170'
dump 3dbb170 3dbb392 | grep 'call.*3ced0f0'
dump 3ced0f0 3ced2f5 | grep -E 'rbx\+0xd0|rbp\+0x(3c|4c)'
dump 3c3c260 3c3cfb1 | awk '$1=="3c3c28d:" || $1=="3c3c294:" || ($1>="3c3ca33:" && $1<="3c3cf05:")'
dump 3cd6600 3cd6a4f | grep -E 'call|0x20$|BYTE PTR \[r[a-z0-9]+\],'
dump 3f1a400 3f1a466
dump 3f1a470 3f1a4f3
dump 3f19e60 3f19f07
dump 3f1a610 3f1a676
objdump -s --start-address=0x458f40 --stop-address=0x458f48 "$elf" | sed 's/[[:space:]]*$//'
cargo test --offline --locked --manifest-path "$s/Cargo.toml" -- --test-threads=1 2>&1 | grep -E '^(test result|test registration_unjail|test protected_current)'
python3 - "$elf" <<'PY'
import subprocess, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
elf = sys.argv[1]
base = 0x3c3c260
for line in subprocess.check_output(['readelf','-lW',elf], text=True).splitlines():
    if line.strip().startswith('LOAD '):
        off, va, _, size = (int(x,16) for x in line.split()[1:5])
        if va <= base < va + size:
            with open(elf,'rb') as f:
                f.seek(off + base - va)
                data = bytearray(f.read(3409))
            break
md = Cs(CS_ARCH_X86,CS_MODE_64)
checks = {0x3c3cd14:'jmp 0x3c3cee4',0x3c3cdd2:'ja 0x3c3cea8',
          0x3c3cdec:'call 0x3cd6600',0x3c3ce86:'ja 0x3c3ceff',
          0x3c3ce98:'call 0x3f1a470',0x3c3ced7:'call 0x3f19e60',
          0x3c3cef1:'call 0x39038f0'}
def agrees(buf):
    decoded = {i.address:i.mnemonic+' '+i.op_str for i in md.disasm(bytes(buf),base)}
    return all(decoded.get(k)==v for k,v in checks.items())
assert agrees(data)
for addr in checks:
    bad = data.copy()
    bad[addr-base+1] ^= 1
    assert not agrees(bad)
    print(hex(addr),checks[addr], 'accepted, byte +1 mutation rejected')
PY
