"""Check the signer short sort and its complete nonterminal frame."""
import sys
import struct
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "signer-sort-dispatch"))
from check import body, cmp_slot, compare, frames, refs, root, sections, short, va

entry, fde, cie = 0x436ca80, 0xea29d8, 0xca6ed8
assert frames[entry] == (entry+257, fde)
caller = body(0x3bcb9a0)
assert caller[0x10d] == 0xe8
assert 0x3bcbab2 + struct.unpack_from("<i", caller, 0x10e)[0] == entry
edge, = [(i,t,s) for i,t,s in refs[root] if short[1] in s]
assert edge[1] == "PLT32"
print("caller target / object sizes", len(caller), len(sections[root]), edge)
print("target 0x3bcba9a", caller[0xfa:0x112].hex())
compare(short, entry, [cmp_slot])
assert refs[short] == [(74, "GOTPCREL", "memcmp-0x0000000000000004")]
eh = short[0], ".eh_frame"
buf = sections[eh]
field, = [i for i,t,s in refs[eh] if t == "PC32" and s == ".text."+short[1]]
start = field-8
size = struct.unpack_from("<I",buf,start)[0]+4
raw = buf[start:start+size]
target = va(fde,84)
assert struct.unpack_from("<I",target)[0]+4 == len(target)
assert struct.unpack_from("<III",raw,4) == (start+4,0,257)
assert buf[:24] == va(cie,24)
print("CIE", hex(cie), buf[:24].hex())
print("section / start / size",len(buf),start,size)
print("raw",raw.hex(),"target",target.hex())
placed = bytearray(raw)
struct.pack_into("<Ii", placed,4,fde+4-cie,entry-fde-8)
print("placed",placed.hex())
if size == 88:
    assert (len(buf),start,len(sections[root])) == (112,24,354)
    assert placed != target and placed[4:84] == target[4:]
    print("rejected terminal 88-byte frame")
else:
    assert (len(buf),start,len(sections[root])) == (408,96,2603)
    assert placed == target
    print("equal raw / placed / total",sum(x==y for x,y in zip(raw,target)),size,len(target))
    for index in (0,4,8,12,19,83):
        bad = placed.copy()
        bad[index] ^= 1
        assert bad != target
        print("rejected changed field or rule",hex(fde+index))
