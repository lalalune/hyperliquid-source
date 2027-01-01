"""RE-007 #3916. Replay two rustc objects against six node #115 FDEs, offline."""
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess as sp
import sys

sys.path.insert(0, "tools")
from elf_index import sections

if not __debug__:
    sys.exit("Run without -O")
P = Path("research/work-items/RE-007-node115-i3916-pair-a")
W = Path("work/i3916-pair-a")
N = Path("artifacts/node/115/hl-node")
sha = lambda b: hashlib.sha256(b).hexdigest()
node = N.read_bytes()
assert sha(node) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
obj = (W/"first/route.o").read_bytes()
assert obj == (W/"second/route.o").read_bytes()
print(P.name, "node115", sha(node), "two equal objects", sha(obj))
report = dict(target=sha(node), object_sha256=sha(obj), xrefs={}, fdes={}, locations={}, bodies={})


def section(data, name):
    s, = [r for r in sections(data) if r["name"] == name]
    return data[s["offset"]:s["offset"]+s["size"]]


segments = [s for s in sections(node) if s["flags"] & 2 and s["type"] != 8]


def read(a, n):
    s, = [s for s in segments if s["address"] <= a and a+n <= s["address"]+s["size"]]
    off = s["offset"] + a - s["address"]
    return node[off:off+n]


relative = {o: v for o, k, v in struct.iter_unpack("<QQq", section(node, ".rela.dyn")) if k == 8}
# Start each disassembly at a decoded .eh_frame FDE. Never scan for E8 bytes.
sizes = {0x3bf4cb0:751, 0x3c09af0:410, 0x3c4a040:331, 0x3ed2280:244,
         0x4717440:363, 0x47175b0:363, 0x5af1de0:452,
         0x3bf61d0:836, 0x3c201e0:421, 0x3ed2180:244, 0x3ed2b10:244,
         0x47172c0:371, 0x45927a0:471, 0x3c11570:871,
         0x1680c10:25, 0x1680cbf:61, 0x1681da0:25}
text, = [s for s in segments if s["name"] == ".text"]
with sp.Popen(["readelf", "-W", "--debug-dump=frames", N], stdout=sp.PIPE) as proc:
    for line in proc.stdout:
        if b" FDE cie=" not in line:
            continue
        start, end = [int(i, 16) for i in line.split(b"pc=")[1].split()[0].split(b"..")]
        if start in sizes:
            assert text["address"] <= start < end <= text["address"] + text["size"]
            assert end-start == sizes[start] and hex(start) not in report["fdes"]
            report["fdes"][hex(start)] = line.decode().strip()
    assert proc.wait() == 0 and len(report["fdes"]) == len(sizes)


def disassemble(start):
    lines = sp.check_output(["objdump", "-dw", "-Mintel", "--start-address="+hex(start),
                             "--stop-address="+hex(start+sizes[start]), N], text=True)
    rows = {}
    for line in lines.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s*((?:[0-9a-f]{2} )+)\s+(.+)", line)
        if m:
            rows[int(m[1], 16)] = (bytes.fromhex(m[2]), m[3].split(" <")[0])
    assert b"".join(b for b, _ in rows.values()) == read(start, sizes[start])
    return rows


def witness(start, pc, prefix):
    raw, asm = outside[start][pc]
    op = bytes.fromhex(prefix)
    assert raw.startswith(op) and len(raw) == len(op) + 4
    dest = pc + len(raw) + struct.unpack("<i", raw[-4:])[0]
    report["xrefs"][hex(pc)] = [hex(start), raw.hex(), asm, hex(dest)]
    return dest


outside = {a:disassemble(a) for a in list(sizes)[:7]}
slot = witness(0x3bf4cb0, 0x3bf4db2, "4c8b2d")
assert outside[0x3bf4cb0][0x3bf4e3b][0] == bytes.fromhex("41ffd5")
report["xrefs"]["0x3bf4e3b"] = ["0x3bf4cb0", "41ffd5", "call r13", hex(relative[slot])]
route = relative[slot]
book = 0x3c09af0
h, ids, h2, ids2, h3, assets = [witness(book, p, "e8") for p in
    (0x3c09b32, 0x3c09b42, 0x3c09bab, 0x3c09bbb, 0x3c09c1b, 0x3c09c2b)]
assert h == h2 == h3 and ids == ids2 and ids != assets
product = witness(0x3c4a040, 0x3c4a168, "e8")
writer = witness(0x4717440, 0x47174b4, "e8")
assert writer == witness(0x47175b0, 0x4717624, "e8")
for pc, width in [(0x47174b4, 20), (0x4717624, 16)]:
    assert read(pc-8, 8) == b"\xba"+struct.pack("<I", width)+bytes.fromhex("4889c6")
price = witness(0x5af1de0, 0x5af1e11, "ff15")
bounds = witness(book, 0x3c09c6e, "ff15")
overflow = witness(0x3ed2280, 0x3ed2332, "ff15")
unwrap, = [o for o,v in relative.items() if v == 0x1680c10]
got = {"panic_bounds_check":bounds, "panic_const_add_overflow":overflow,
       "unwrap_failed":unwrap, "3ext5price17h":price}
assert [relative[x] for x in got.values()] == [0x1680cbf, 0x1681da0, 0x1680c10, 0x3c11570]
report["got"] = {hex(x):hex(relative[x]) for x in [slot, *got.values()]}

# Match Location contents. Disjoint references select among identical records.
anchors = [witness(book, 0x3c09c61, "488d15"), witness(0x3c4a040, 0x3c4a17b, "488d15")]
anchors += [witness(0x3ed2280, pc, op) for pc, op in
            [(0x3ed232b,"488d3d"), (0x3ed2347,"488d3d"), (0x3ed2354,"488d05"), (0x3ed2367,"488d3d")]]
osec = sections(obj)
sym = list(struct.iter_unpack("<IBBHQQ", section(obj, ".symtab")))
names = section(obj, ".strtab")


def relas(name):
    if not any(s["name"] == ".rela"+name for s in osec):
        return
    for off, info, add in struct.iter_unpack("<QQq", section(obj, ".rela"+name)):
        n, typ, _, idx, val, _ = sym[info >> 32]
        assert val == 0
        ref = osec[idx]["name"] if typ & 15 == 3 else names[n:].split(b"\0")[0].decode()
        yield off, info & 0xffffffff, ref, add


def location(ref):
    loc = section(obj, ref)
    (pos, kind, path, add), = relas(ref)
    assert (pos, kind, path, len(loc)) == (0, 1, ".rodata.str1.1", 24)
    n, line, col = struct.unpack("<QII", loc[8:])
    filename = section(obj, path)[add:add+n]
    candidates = anchors
    if filename == b"l1/src/spot_meta.rs" and line in (119, 1206):
        candidates = [o for o in relative if 0x63f3c20 <= o < 0x64df230]
    dest, = [a for a in candidates if read(a, 24) == loc and read(relative[a], n) == filename]
    report["locations"][hex(dest)] = [filename.decode(), line, col, loc.hex(), hex(relative[dest])]
    return dest


def function(marker):
    name, = [s["name"] for s in osec if s["name"].startswith(".text.") and marker in s["name"]]
    return name


caller = function("5route17h")
direct = [name for _, k, name, _ in relas(caller) if k == 4]
assert len(direct) == 7 and direct[0] == direct[2] == direct[4] == function("4hash17h")
assert direct[1] == direct[3] != direct[5] and all("12get_index_of17h" in direct[i] for i in (1,5))
assert direct[6] == function("7combine17h")
address = {caller:route, direct[0]:h, direct[1]:ids, direct[5]:assets, direct[6]:product,
           function("5write17h"):writer}
assert list(address.values()) == [0x3bf61d0,0x47172c0,0x3ed2180,0x3ed2b10,0x3c201e0,0x45927a0]
old = json.loads(Path("research/byte-windows/fp-risk.json").read_text())["windows"]
prior, = [r for r in old if r["start"] == route]
assert prior["id"] == "node115-risk-spot-route-3bf61d0"
assert sha(section(obj, caller)) == prior["source"]["body_sha256"] == sha(Path(prior["source"]["path"]).read_bytes())
report["baseline"] = prior["id"]
assert prior["end"] - prior["start"] == sizes[route]

# Only PLT32 to sections in this object, GOTPCREL and Location PC32.
# Compute every operand before reading any of the six comparison ranges.
placed = {}
for name, va in address.items():
    raw = section(obj, name)
    n, = [size for _, k, _, idx, val, size in sym
          if k & 15 == 2 and val == 0 and osec[idx]["name"] == name]
    assert n == sizes[va] == len(raw)
    body = bytearray(raw)
    fields = []
    for i, k, ref, add in relas(name):
        assert add == -4 and body[i:i+4] == bytes(4)
        assert not fields or fields[-1]["offset"] + 4 <= i
        if k == 4:
            dest = address[ref]
            assert raw[i-1] == (0xe9 if dest == product else 0xe8)
        elif k == 9:
            dest, = [g for stem, g in got.items() if stem in ref]
            assert dest == price or raw[i-2:i] == bytes.fromhex("ff15")
        else:
            assert k == 2 and ref.startswith(".data.rel.ro.")
            dest = location(ref)
        struct.pack_into("<i", body, i, dest+add-va-i)
        fields.append(dict(offset=i, kind=k, symbol=ref, addend=add, destination=hex(dest)))
    placed[va] = bytes(body)
    report["bodies"][hex(va)] = dict(section=name, size=n, raw=raw.hex(), raw_sha256=sha(raw),
                                      placed=body.hex(), placed_sha256=sha(body), relocations=fields)

assert len(report["locations"]) == 8
assert placed[route][0x2db] == 0xe9
assert route + 0x2e0 + struct.unpack_from("<i", placed[route], 0x2dc)[0] == product


# Post-placement check of the caller instruction boundaries and argument moves.
rows = disassemble(route)
report["selector_edges"] = {
    hex(pc):[b.hex(), asm] for pc, (b, asm) in rows.items()
    if asm.startswith("call") or pc == 0x3bf6406 or 0x3bf6471 <= pc <= 0x3bf64ab
}
for f in report["bodies"][hex(route)]["relocations"]:
    if f["kind"] == 4:
        pc = route+f["offset"]-1
        b, asm = rows[pc]
        assert len(b) == 5 and pc+5+struct.unpack("<i", b[1:])[0] == int(f["destination"],16)
assert rows[0x3bf6481][0] == rows[0x3bf648f][0] == bytes.fromhex("ffd5")


def differences(a, b):
    return [[i, x, y] for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]


residual = [447,451,464,476,481,607,623,624,628,629,633,642,648]
bits = shifts = 0
for va, body in placed.items():
    record = report["bodies"][hex(va)]
    raw, native = bytes.fromhex(record["raw"]), read(va, len(body))
    fields = record["relocations"]
    mask = {p for f in fields for p in range(f["offset"], f["offset"]+4)}
    d = differences(body, native)
    assert [i for i, _, _ in d] == (residual if va == route else [])
    assert not mask.intersection(residual if va == route else [])
    if va == route:
        assert sha(native) == prior["target_body_sha256"]
    record.update(target=native.hex(), target_sha256=sha(native), raw_equal=len(body)-len(differences(raw,native)),
                  placed_equal=len(body)-len(d), differences=d, nonrelocation_bytes=len(body)-len(mask))
    print(hex(va), len(body), "raw", record["raw_equal"], "RELA", len(fields),
          "placed", record["placed_equal"], "differences", d)
    # Require the exact observed mismatch triples, even at the 13 differing bytes.
    for p in range(len(body)):
        bad = bytearray(body)
        bad[p] ^= 1
        assert differences(bad, native) != d
        bits += 1
    for f in fields:
        p = f["offset"]
        bad = bytearray(body)
        struct.pack_into("<i", bad, p, int(f["destination"],16)+8-va-p-4)
        assert differences(bad, native) != d
        shifts += 1

# Same extent and relocation pattern, different addressing of 24/120-byte buckets.
swapped = {}
for a, b in [(ids, assets), (assets, ids)]:
    other = bytes.fromhex(report["bodies"][hex(b)]["raw"])
    fields = report["bodies"][hex(a)]["relocations"]
    fixed = set(range(len(other))) - {f["offset"]+j for f in fields for j in range(4)}
    swapped[hex(a)] = [i for i in sorted(fixed) if other[i] != read(a, len(other))[i]]
    assert swapped[hex(a)] == [122,123,124,130,131]
assert (bits, shifts) == (2587, 42)
report["controls"] = dict(single_bit_rejections=bits, shifted_destinations=shifts,
                          swapped_lookup_differences=swapped)
rows = list(report["bodies"].values())
report["summary"] = {k:sum(r[k] for r in rows) for k in ("size","raw_equal","nonrelocation_bytes","placed_equal")}
report["summary"].update(windows=len(rows), raw_exact=sum(r["raw_equal"] == r["size"] for r in rows),
                         exact_after_placement=sum(not r["differences"] for r in rows),
                         unresolved=sum(bool(r["differences"]) for r in rows))
print(report["summary"], report["controls"])
out = json.dumps(report, indent=2, sort_keys=True)+"\n"
(W/"records.json").write_text(out)
if "--export" in sys.argv:
    (P/"records.json").write_text(out)
assert out == (P/"records.json").read_text()
print("PASS records.json", sha(out.encode()))
