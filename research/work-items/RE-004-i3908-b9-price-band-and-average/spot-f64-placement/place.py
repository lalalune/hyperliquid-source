from pathlib import Path
import json
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "side-band-placement"))
from compare import bounds, callee, dyn, elf, extract, im, location, panic, path, witness

w = Path("work/i3908/float")
start, end = 0x50be9e0, 0x50bea85
assert (start, end) in bounds
obj = w / "scale1.o"
body, refs = extract(obj, "spot_f64", None)
assert len(body) == end-start
print("compiler", elf.sha(body), body.hex())
table = witness(0x50beb95, "lea")
section, = [s for s in elf.sections(obj.read_bytes()) if "5SCALE" in s["name"]]
assert section["size"] == 2048 and section["name"] == refs[2][4]
data = obj.read_bytes()[section["offset"]:section["offset"]+2048]
captured = im.get(table, 2048)
assert data == captured
print("table", hex(table), elf.sha(data), elf.sha(captured), data.hex())
for i in range(len(data)):
    bad = bytearray(data)
    bad[i] ^= 1
    assert bad != captured

pool = {}
for site, op in [(0x50beb79,"punpckldq"), (0x50beb81,"subpd")]:
    addr = witness(site, op)
    pool[im.get(addr, 16)] = addr
calls = {
    "panic_bounds_check": panic,
    "unwrap_failed": callee(witness(0x3c49420, "call"), True),
    "panic_const_sub_overflow": callee(witness(0x3c4942d, "call"), True),
}
locations = [witness(0x3c49419, "lea"), location, witness(0x3c49426, "lea")]
for a in locations:
    assert dyn[a][:2] == (8, path)
placed = bytearray(body)
assert [r[0] for r in refs] == [79,87,109,123,129,136,148,155,161]
for off, kind, add, label, sec, payload in refs:
    assert add == -4 and body[off:off+4] == bytes(4)
    if kind == 9:
        dest, = [a for name,a in calls.items() if name in label]
    else:
        assert kind == 2
        if sec.startswith(".data.rel.ro."):
            dest, = [a for a in locations if payload == bytes(8)+im.get(a+8,16)]
        elif sec == section["name"]:
            assert payload == data[:len(payload)]
            dest = table
        else:
            assert sec == ".rodata.cst16"
            dest = pool[payload[:16]]
    struct.pack_into("<i", placed, off, dest + add - start - off)
    print("RELA", off, kind, add, label or sec, hex(dest), placed[off:off+4].hex())
target = im.get(start, end-start)
print("target", hex(start), hex(end), elf.sha(target), target.hex())
print("placed", elf.sha(placed), placed.hex())
assert placed == target
for j in range(len(body)):
    bad = placed.copy()
    bad[j] ^= 1
    assert bad != target
for off,*_ in refs:
    bad = placed.copy()
    struct.pack_into("<i", bad, off, struct.unpack_from("<i", placed, off)[0]+8)
    assert bad != target

results = (w/"values").read_text().splitlines()
scales = struct.unpack("<256d", captured)
expected = [str(int.from_bytes(struct.pack("<d", float(raw)/f), "little"))
            for f in scales for raw in (0, 1, 2**53-1, 2**53+1, 2**64-1)]
assert results[:1280] == expected
for i in (1, 0, 0, 2):
    line, col = struct.unpack("<II", im.get(locations[i]+16, 8))
    expected.append(f"{im.get(path,19).decode()} {line} {col}")
assert results == expected
print("values", elf.sha((w/"values").read_bytes()), results[-4:])
diff = [i for i,f in enumerate(scales) if float(10**i) != f]
assert len(diff) == 195 and diff[0] == 25
print("first counterexample", diff[0], scales[25].hex(), float(10**25).hex())
print(json.dumps(dict(raw=sum(a==b for a,b in zip(target,body)), placed=len(body),
                      masks=0, shifted=len(refs), code_flips=len(body), data_flips=len(data),
                      table_equal=len(data), rounded_integer_misses=len(diff), values=1280, errors=4)))
