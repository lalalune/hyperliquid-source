#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
c=src/node115-three-digit-decimal
b=artifacts/node/115/hl-node
d=$(mktemp -d work/method.XXXXXX)
echo 'RE-001 #3906 Linux x86-64'
rustc -V
objdump --version | head -1
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" "$c/lib.rs"
readelf -Wr "$b" | grep '064e24c8 .*RELATIVE .*2e4fe40'
readelf -wf "$b" | grep -E ' FDE .*pc=0*(17985c0|2e4fe40|2e54570)\.\.'
python3 - "$b" "$d/oracle" <<'PY'
import sys,struct,elftools
from elftools.elf.elffile import ELFFile
print(sys.version.split()[0],elftools.__version__)
f=open(sys.argv[1],'rb')
elf=ELFFile(f)
def read(section,va,n):
    s=elf.get_section_by_name(section)
    i=va-s['sh_addr']
    assert 0<=i<=s['sh_size']-n
    f.seek(s['sh_offset']+i)
    return f.read(n)
table=read('.rodata',0x61a00c,256)
assert all(x in (0,i) for i,x in enumerate(table))
print('table',table.hex())
j=read('.rodata',0x618914,32)
print('length jumps',j.hex(),[hex(0x618914+i) for i in struct.unpack('<8i',j)])
tags=[]
for va in [0x2e500d4,0x2e4fe8f,0x2e5004e,0x2e4feca,0x2e5010b,0x2e4ff8e,0x2e4ffb9,0x2e50091,0x2e4ff23]:
    code=read('.text',va,3)
    assert code[:2]==bytes.fromhex('c603')
    tags.append(code[2])
print('standard stores',tags)
open(sys.argv[2],'wb').write(table+bytes(tags))
PY
for bounds in 17987cc:179884e 2e4fe40:2e5014e 2e54570:2e548f4; do
    objdump -d -Mintel --start-address=0x${bounds%:*} --stop-address=0x${bounds#*:} "$b" | cut -d'<' -f1 | sed 's/ *$//'
done
cargo test --offline --locked --manifest-path "$c/Cargo.toml" --lib --quiet
for mode in debug opt length alphabet; do
    cp "$c/lib.rs" "$d/lib.rs"
    flags=(-O)
    case "$mode" in
        debug) flags=();;
        length) sed -i 's/other.len() < 15/other.len() <= 15/' "$d/lib.rs";;
        alphabet) sed -i 's/b"!\*/b"!#*/' "$d/lib.rs";;
    esac
    rustc --edition=2024 "${flags[@]}" --crate-name decimal --crate-type rlib "$d/lib.rs" -o "$d/libdecimal.rlib"
    rustc --edition=2024 "${flags[@]}" "$p/probe.rs" --extern decimal="$d/libdecimal.rlib" -o "$d/test"
    echo "$mode"
    if [[ $mode == length || $mode == alphabet ]]; then
        if "$d/test" "$d/oracle" 2>"$d/error"; then exit 1; fi
        grep -A2 'assertion .* failed' "$d/error"
    else
        "$d/test" "$d/oracle"
    fi
done
