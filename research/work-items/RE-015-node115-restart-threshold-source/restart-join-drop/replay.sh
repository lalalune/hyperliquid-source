set -euo pipefail
p=$(dirname "$0")
b=artifacts/node/115/hl-node
c=src/node115-restart-delay
s=$c/comparison/join_drop.rs
w=work/i3927/restart-join-drop
echo 'RE-012 #3927 #115'
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" "$s" "$c"/{src/child.rs,Cargo.lock,tests/child.rs}
uname -sm
rustc -Vv
python3 -V
objdump --version | head -1
readelf -wf "$b" | grep -A1 '^004d2e84'
readelf -Wr "$b" | grep -E '^00000000064(df4a0|ee178) '
objdump -wd -Mintel --start-address=0x2ac0140 --stop-address=0x2ac01f5 "$b"
objdump -wd -Mintel --start-address=0x63f0a50 --stop-address=0x63f0a60 "$b"
for run in a b; do
  dir=$w/$run
  mkdir -p "$dir"
  rustc --edition 2024 -O -Clto=thin -Ccodegen-units=16 -Coverflow-checks=yes --emit=obj --out-dir "$dir" "$s"
  o=("$dir"/join_drop.join_drop*-cgu.0.rcgu.o)
  test "${#o[@]}" = 1
  sec=$(objdump -h "$o" | awk '/\.text.*drop_in_place.*Request/{print $2}')
  objcopy -O binary -j "$sec" "$o" "$dir/code"
  objcopy -O binary -j ".gcc_except_table.${sec#.text.}" "$o" "$dir/lsda"
  objdump -r -j "$sec" "$o" | awk '/R_X86_64/{print $1,$2,$3}' >"$dir/rel"
  if test "$run" = a; then objdump -wdr -Mintel -j "$sec" "$o"; fi
  sha256sum "$dir"/{code,lsda,rel}
done
for part in code lsda rel; do cmp "$w/a/$part" "$w/b/$part"; done
python3 - "$w/a" <<'PY'
from pathlib import Path
from hashlib import sha256
import sys, struct, json
d=Path(sys.argv[1])
b=Path('artifacts/node/115/hl-node').read_bytes()
a=0x1179d6d
base=0x2ac0140
assert a+struct.unpack_from('<i',b,a)[0]==0x25bc0c
assert a-9+struct.unpack_from('<i',b,a-9)[0]==base
size=struct.unpack_from('<I',b,a-5)[0]
src=(d/'code').read_bytes()
target=b[base-4096:base-4096+size]
assert size==len(src)==181
lsda=(d/'lsda').read_bytes()
assert lsda[:14]==b[0x25bc0c:0x25bc1a]==bytes.fromhex('ffff010a7e039501008101340000')
print('LSDA',lsda.hex(),'14 bytes before padding')
rows=[line.split() for line in (d/'rel').read_text().splitlines()]
assert [int(r[0],16) for r in rows]==[46,92,169,177]
entries=[]
for at,kind,value in rows:
    pos=int(at,16)
    sym,addend=value.split('-')
    assert int(addend,16)==4 and src[pos:pos+4]==bytes(4)
    if pos==177:
        assert (kind,sym)==('R_X86_64_PLT32','_Unwind_Resume')
        dest=0x63f0a50
    else:
        assert (kind,sym)==('R_X86_64_GOTPCREL','_rjem_sdallocx')
        dest=0x64df4a0
    print(at,kind,value,hex(dest))
    entries.append((pos,dest))
def qualifies(data,bindings=entries):
    if len(data)!=size:return False
    raw=bytearray(data)
    for pos,dest in bindings:
        if raw[pos:pos+4]!=bytes(4):return False
        struct.pack_into('<i',raw,pos,dest-(base+pos+4))
    return raw==target
assert qualifies(src)
assert not qualifies(src[:-1]) and not qualifies(src+b'\0')
for i in range(size):
    altered=bytearray(src)
    altered[i]^=1
    assert not qualifies(altered)
for i,(pos,dest) in enumerate(entries):
    assert not qualifies(src,entries[:i]+[(pos,dest+8)]+entries[i+1:])
print(json.dumps(dict(va=hex(base),size=size,raw_equal=sum(x==y for x,y in zip(src,target)),
    source_sha256=sha256(src).hexdigest(),target_sha256=sha256(target).hexdigest(),
    outside_fields_equal=size-4*len(entries),placed_equal=size,negative_controls=size+6)))
PY
bash "$p/../restart-join/replay.sh" >"$w/child.log"
grep 'test result' "$w/child.log"
echo 'Two builds and child replay complete'
