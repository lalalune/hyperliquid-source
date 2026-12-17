"""Resolve existing wave4 compiler FDE candidate against the loader's comparator."""
from pathlib import Path
from hashlib import sha256
import json
import struct

def digest(data):
    return sha256(data).hexdigest()

p=Path(__file__).resolve().parent
wave=p.parents[1]/"RE-002-node115-thinlto-wave4-census"
image=Path("artifacts/node/115/hl-node").read_bytes()
assert __debug__ and digest(image)=="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
start,end=0x159fca0,0x159fde1
record,=[r for r in json.loads((wave/"census.json").read_text())["records"] if r["start"]==start]
assert record["end"]==end and record["source_offset"]==51404
raw=(wave/"bodies.bin").read_bytes()[51404:51725]
assert digest(raw)==record["source_body_sha256"]=="8be577cefcbb67475b5ac61ba9a94fa059809385212aa4f2edd5be4b072c0085"
target=image[start-4096:end-4096]
assert digest(target)==record["target_body_sha256"]
lines=(p/"test.log").read_text().splitlines()
direct,=[bytes.fromhex(l.split()[-1]) for l in lines if l.startswith("direct Rust ")]
assert len(raw)==len(direct)==len(target)==321
sites=[]
linked=bytearray(raw)
local=bytearray(direct)
for i,(off,addr,value) in enumerate([(32,0x454f70,0xbf),(40,0x4522d0,25),(48,0x456a60,32)]):
    rel=record["relocations"][i]
    assert rel==dict(offset=off,kind=2,width=4,addend=-4)
    literal=bytes([value])*16
    assert image[addr:addr+16]==literal
    assert f"constant .LCPI151_{i} {literal.hex()}" in lines
    assert any(l.startswith(f"{off:016x} R_X86_64_PC32") and f".LCPI151_{i}-0x0000000000000004" in l for l in lines)
    assert raw[off:off+4]==direct[off:off+4]==bytes(4)
    for body in (linked,local):
        struct.pack_into("<i",body,off,addr-4-(start+off))
    sites.append(dict(**rel,destination=addr,constant=literal.hex()))
assert linked==target
assert [i for i,(a,b) in enumerate(zip(local,target)) if a!=b]==[23,24,25,153]
for site in sites:
    bad=linked.copy()
    bad[site["offset"]]^=1
    assert bad!=target
    wrong=bytearray.fromhex(site["constant"])
    wrong[0]^=1
    assert wrong!=image[site["destination"]:site["destination"]+16]
assert sum(a==b for a,b in zip(raw,target))==309
print(json.dumps(dict(start=start,end=end,source_offset=0,source_body_sha256=digest(raw),
    source="compiler.hex",origin_offset=51404,symbol=record["symbol"],target_body_sha256=digest(target),
    linked_body_sha256=digest(linked),relocations=sites,raw_equal_bytes=309,linked_equal_bytes=321,
    independent_rust_equal_bytes=317,independent_differences=[23,24,25,153]),indent=2))
assert (p/"compiler.hex").read_text()==raw.hex()+"\n"
