"""RE-007 #3916. Finite link of the two oracle staging map inserts."""
import sys
import struct
import json
import math
from pathlib import Path
from hashlib import sha256

here = Path(__file__).resolve().parent
source = here.parents[1] / 'RE-001-node115-alt-l1map-insert'
sys.path.insert(0, str(source))
import rebuild as r

build = Path(sys.argv[1])
name, raw, rows, table = r.extract(build)['u64_opt_u64']
print(name, len(raw), sha256(raw).hexdigest(), table.hex())
functions = {s for _, kind, _, s in rows if kind == 4 and s != '_Unwind_Resume'}
defs = {}
for path in sorted((build/'x86_64-unknown-linux-gnu/release/deps').glob('l1map_insert_probe-*.o')):
    if path.read_bytes()[:4] != b'\x7fELF':
        continue
    obj = r.Object(path)
    for sym, kind, section, base, length in obj.symbols:
        sym = r.portable(sym)
        if kind == 2 and section and sym in functions:
            code = obj.content(section)[base:base+length]
            fields = [(a-base,k) for a,k,_,_ in obj.relocations(section) if base <= a < base+length]
            assert defs.setdefault(sym, (code, fields)) == (code, fields)
print("source relocations",rows)

target = r.Target()
print("node115",r.SHA)
starts = (0x2dbefa0, 0x4dd3d10)
assert len(rows) == 13 and len(raw) == 1129 and len(functions) == 6
candidates = {}
for sym, (code, fields) in sorted(defs.items()):
    assert all(k in (2, 4, 9, 41, 42) for _,k in fields)
    mask = {a+i for a,_ in fields for i in range(4)}
    pool = sorted(a for a, f in target.fdes.items() if f['end']-a == len(code) and a not in starts)
    matches = [a for a in pool if all(i in mask or v == code[i] for i,v in enumerate(target.body(a)))]
    print("helper", sym, len(code), sha256(code).hexdigest(), fields, len(pool), list(map(hex, matches)))
    if not matches: continue
    candidates[sym] = matches

assert functions == defs.keys()
# Cross-build layout alternatives when ThinLTO changed a helper extent.
library = source.parent / "RE-001-node115-alt-l1map-library"
mono = source.parent / "RE-002-node115-wave20-sysroot-mono-census"
witnesses = [0x2dc1c50, 0x4dd0660]
bindings = {}
for witness in witnesses:
    _, refs = r.compare(target, witness, raw, rows, table)
    for ref in refs:
        if ref["symbol"] in functions:
            bindings.setdefault(ref["symbol"],set()).add(int(ref["destination"],16))
for packet, filename in [(library,"records.json"), (mono,"windows.json")]:
    index = json.loads((packet/filename).read_text())
    assert index.get("target_sha256",index.get("target_binary",{}).get("sha256")) == r.SHA
    archive = (packet/"bodies.bin").read_bytes()
    for sym in sorted(functions - candidates.keys()):
        if packet == library:
            if '8BTreeMap' not in sym:
                continue
            families = {v["function"] for v in index["records"] if v["start"] in bindings[sym]}
            assert families == {5}
            pool = [v for v in index["records"] if v["function"] in families]
        else:
            method, = [s for s in ('dying_next','insert_mut') if s in sym]
            pool = [v for v in index["records"] if v["demangled"].endswith("::"+method)
                    and v["end"]-v["start"] in {len(target.body(b)) for b in bindings[sym]}]
            anchors = {v["source_body_sha256"] for v in pool if v["start"] in bindings[sym]}
            print("anchor",method,sorted(anchors),len(pool))
            pool = [v for v in pool if v["source_body_sha256"] in anchors]
        matches = set()
        for v in pool:
            a = v['start']
            size = v['end']-a
            off = v['source_offset']
            code = archive[off:off+size]
            assert sha256(code).hexdigest() == v['source_body_sha256']
            assert a not in starts and len(target.body(a)) == size
            mask = {f['offset']+i for f in v['relocations'] for i in range(f['width'])}
            assert all(i in mask or b == code[i] for i,b in enumerate(target.body(a)))
            matches.add(a)
            print("alternative",sym,hex(a),size,v['source_body_sha256'],sorted(mask))
        assert matches
        candidates[sym] = sorted(matches)
assert candidates.keys() == functions
assert all(bindings[k].issubset(v) for k,v in candidates.items())
print("counts",[(s,len(v)) for s,v in sorted(candidates.items())])
assert len({i for a,_,_,_ in rows for i in range(a,a+4)}) == 52
out = bytearray()
for start, sibling, callers in [(starts[0], 0x2dc1c50, [0x2c4efa0]),
                                (starts[1], 0x4dd0660, [0x55bbaf0, 0x55bc580])]:
    # Same Rust instantiation in an unmeasured neighboring map supplies shared bindings.
    _, refs = r.compare(target, sibling, raw, rows, table)
    options = dict(candidates)
    for (off, kind, add, sym), ref in zip(rows, refs, strict=True):
        assert add == -4 and raw[off:off+4] == bytes(4)
        if sym in functions:
            continue
        address = int(ref.get('slot', ref['destination']), 16)
        assert options.setdefault(sym, [address]) == [address]
        print("witness", hex(sibling), off, ref)
    for caller in callers:
        call = target.body(caller)[0x3a0:0x3a5]
        assert call[0] == 232 and caller+0x3a5+struct.unpack('<i',call[1:])[0] == start
        print("xref",hex(caller+0x3a0), call.hex(), hex(start))
    print("combinations", math.prod(map(len,options.values())))
    body = target.body(start)
    assert len(body) == len(raw) and table and target.read(target.fdes[start]['lsda'],len(table)) == table
    placed = bytearray(raw)
    for sym, choices in sorted(options.items()):
        uses = [(off, add) for off, _, add, s in rows if s == sym]
        successful = []
        for address in choices:
            trial = {off: struct.pack('<i',address+add-start-off) for off,add in uses}
            differences = [off+i for off,b in trial.items() for i,v in enumerate(b) if body[off+i] != v]
            print("trial",hex(start),hex(address),[(i,b.hex()) for i,b in trial.items()],differences)
            if not differences:
                successful.append(trial)
        only, = successful
        for off,b in only.items():
            placed[off:off+4] = b
    assert placed == body
    print("equal", hex(start), hex(start+len(body)), len(out), sum(a==b for a,b in zip(raw,body)),
          len(body), sha256(placed).hexdigest(), sha256(body).hexdigest())
    for off in (0x38, 986, 1053, 1125):
        corrupt = placed.copy()
        corrupt[off] ^= 1
        assert corrupt != body
        print("control", off, sha256(corrupt).hexdigest())
    out.extend(placed)
Path(sys.argv[2]).write_bytes(out)
