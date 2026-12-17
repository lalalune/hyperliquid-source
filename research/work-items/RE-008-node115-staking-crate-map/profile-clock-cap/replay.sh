#!/bin/bash
set -euo pipefail
elf=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
sha256sum "$elf"
rustc -V
cargo -V
objdump --version | head -1
readelf -wf "$elf" | grep -E "pc=0+(3c3d480|3d66200|15ed960|162a9a0|16290d0)\.\."
readelf -rW "$elf" | grep -E "^0+(64e7e88|64e0f70|64e0f78|64e0aa0) "
dump() {
    objdump -Mintel -dw --start-address=0x$1 --stop-address=0x$2 "$elf" | sed -nE '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
}
dump 3c3eb24 3c3ec67
dump 3c3f050 3c3f087
dump 3d66200 3d6631e
dump 15ed960 15ed96e
dump 15eda39 15eda79
dump 15edae7 15edb81
dump 162a9a0 162aaa2
dump 16290d0 16292ae
objdump -s --start-address=0x4679d0 --stop-address=0x4679dc "$elf"
python3 - <<'PY'
import struct, subprocess
elf = "artifacts/node/115/hl-node"
def read(va,n):
    for line in subprocess.check_output(["readelf","-lW",elf],text=True).splitlines():
        fields=line.split()
        if not fields or fields[0]!="LOAD":
            continue
        offset,start,_,size=map(lambda v:int(v,16),fields[1:5])
        if start<=va and va+n<=start+size:
            with open(elf,"rb") as f:
                f.seek(offset+va-start)
                return f.read(n)
    raise ValueError(va)
cap,=struct.unpack("<Q",read(0x3d66237,8))
word,seconds,nanos=struct.unpack("<III",read(0x4679d0,12))
y=(word>>13)-1
max_day=365*y+y//4-y//100+y//400+((word>>4)&511)
print("fallback",max_day,seconds,nanos,"cap",cap)
assert (max_day,seconds,nanos)==(95745399,86399,999999999)
for duration,expected in [(9223372036,(825914,86399,200000000)),(9223372037,(825915,0,54775807))]:
    total=763200000000+min(duration*10**9,cap)
    whole,ns=divmod(total,10**9)
    days,sec=divmod(whole,86400)
    actual=(719163+days,sec,ns)
    print(duration,actual)
    assert actual==expected
PY
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml
