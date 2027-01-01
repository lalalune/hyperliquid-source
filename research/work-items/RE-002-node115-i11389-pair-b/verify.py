"""RE-002 #11389. Verify two fresh ThinLTO object sets against node 115."""
import hashlib
import json
import mmap
from pathlib import Path
import struct
import sys

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections

if not __debug__:
    raise SystemExit("Run without -O")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA = 0x3b6a760
# ELF placement hypotheses, independent of reading the five displacements.
FIX = [(34, 2, 0x6472b48), (56, 9, 0x64dfed0), (78, 2, 0x452a050),
       (90, 2, 0x44f07a), (100, 4, 0x3046740)]
MASK = {p+i for p, _, _ in FIX for i in range(4)}
sha = lambda x: hashlib.sha256(x).hexdigest()


def objects(run):
    """Index defined functions/data and their actual SHT_RELA records."""
    folder = ROOT / "work/i11389-pair-b" / run / "x86_64-unknown-linux-gnu/release/deps"
    table = {}
    for path in sorted(folder.glob("tagged_byte-*.rcgu.o")):
        b = path.read_bytes()
        if not any(t in b for t in (b"U8Deserializer", b"Unexpected$u20$as", b"Expected$GT$3fmt",
                                     b"decode..Error$u20$as", b"44_$LT$$RF$T$u20$as")):
            continue
        assert struct.unpack_from("<HH", b, 16) == (1, 62)
        sec = sections(b)
        head = struct.unpack_from("<Q", b, 40)[0]
        links = lambda i: struct.unpack_from("<II", b, head + 64*i + 40)
        raw = lambda i: b[sec[i]["offset"]:sec[i]["offset"]+sec[i]["size"]]
        st, = [i for i, s in enumerate(sec) if s["type"] == 2]
        names = raw(links(st)[0])
        symbols = list(struct.iter_unpack("<IBBHQQ", raw(st)))
        def name(sym):
            n = sym[0]
            return names[n:names.index(0, n)].decode() if n else sec[sym[3]]["name"]
        rel = {}
        for i, s in enumerate(sec):
            if s["type"] == 4:
                link, to = links(i)
                assert link == st and to not in rel
                rel[to] = [(p, r & 0xffffffff, a, name(symbols[r >> 32]))
                           for p, r, a in struct.iter_unpack("<QQq", raw(i))]
        for sym in symbols:
            _, kind, _, idx, pos, n = sym
            if not idx or not n or kind & 15 not in (1, 2) or pos or sec[idx]["size"] != n:
                continue
            key = name(sym)
            if not (key in ("UNSIGNED", "SIGNED") or key.startswith("anon.") or
                    any(x in key for x in ("8Deserializer", "Expected$GT$3fmt", "Unexpected$u20$as",
                                           "decode..Error$u20$as", "44_$LT$$RF$T$u20$as"))):
                continue
            if "8Deserializer" in key and "15deserialize_any" in key:
                assert kind & 15 == 2 and sec[idx]["flags"] & 4
                eh, = [j for j, s in enumerate(sec) if s["name"] == ".eh_frame"]
                off, = [o for o, k, a, v in rel[eh] if (k, a, v) == (2, 0, sec[idx]["name"])]
                frame = raw(eh)
                assert frame[:24] == image[0xca6ed8:0xca6ef0]
                assert struct.unpack_from("<III", frame, off-8) == (28, off-4, 0)
                assert frame[off+4:off+24] == image[0xe3c69c:0xe3c6b0]
            assert key not in table, key
            table[key] = raw(idx), rel.get(idx, [])
    return table


def fde(at, addr, size):
    length, cie, rel, extent = struct.unpack_from("<IIiI", image, at)
    assert (at+8+rel, extent) == (addr, size)
    return image[at:at+4+length].hex()


def code(addr, size):
    return image[addr-4096:addr-4096+size]


def linked_helper(packet, addr, symbol, size):
    d = P.parent / ("RE-002-node115-" + packet)
    doc = json.loads((d / "linked-comparison.json").read_text())
    assert doc["target_sha256"] == SHA
    row, = [r for r in doc["records"] if r["id"].endswith(f"-{addr:x}")]
    assert row["length"] == size and row.get("symbol", row.get("source_symbol")).split("17h")[0] == symbol.split("17h")[0]
    off = row["offset"]
    data = (d / "linked-code.bin").read_bytes()[off:off+size]
    assert data == code(addr, size) and sha(data) == row["sha256"]
    return sha(data)


def placed(body, refs, bindings=FIX):
    assert len(body) == 120 and len(refs) == len(bindings) == 5
    out = bytearray(body)
    for (pos, kind, add, _), (p, k, address) in zip(refs, bindings):
        assert (pos, kind, add, body[pos:pos+4]) == (p, k, -4, bytes(4))
        struct.pack_into("<i", out, p, address+add-(VA+p))
    return bytes(out)


def measure(x):
    diff = [i for i, (a, b) in enumerate(zip(x, native, strict=True)) if a != b]
    return dict(body=x.hex(), sha256=sha(x), raw_equal=len(x)-len(diff), raw_diff=diff,
                fixed_diff=sorted(set(diff)-MASK))


def compare(run):
    obj = objects(run)
    variants = {}
    for label, token in (("SIGNED", "I8Deserializer"), ("UNSIGNED", "U8Deserializer")):
        [(off, kind, add, sym)] = obj[label][1]
        assert (off, kind, add) == (0, 1, 0) and token in sym and "15deserialize_any" in sym
        body, refs = obj[sym]
        result = placed(body, refs)
        assert (result == native) == (label == "UNSIGNED")
        variants[label] = dict(symbol=sym, relocations=refs, **measure(body))
    assert variants["SIGNED"]["relocations"] == refs
    assert variants["SIGNED"]["fixed_diff"] == [8, 10, 21]
    assert body[8:12] == bytes.fromhex("400fb6c6") and body[21] == 1
    for short, fields in ((body[:-1], refs), (body, refs[:-1])):
        try:
            placed(short, fields)
        except AssertionError:
            continue
        raise ValueError("accepted missing bytes or relocation")
    table, unexpected, display, literal, custom = [r[3] for r in refs]
    data, [(p, k, a, method)] = obj[table]
    assert data == struct.pack("<4Q", 0, 32, 8, 0) == image[0x6470b48:0x6470b68]
    assert (p, k, a) == (24, 1, 0) and "Expected$GT$3fmt" in method
    assert obj[method] == (code(0x3b5f020, 24), [])
    assert "Display$GT$3fmt" in display and obj[display] == (code(0x452a050, 16), [])
    assert obj[literal] == (image[0x44f07a:0x44f098], [])
    assert "Unexpected" in unexpected and "rmp_serde..decode..Error" in custom
    helpers = {}
    for symbol, addr, n, packet in [(unexpected, 0x5c4f380, 705, "json-serde-format-link"),
                                     (custom, 0x3046740, 154, "rmp-shared-link")]:
        x, fields = obj[symbol]
        helpers[hex(addr)] = dict(local_length=len(x), local_sha256=sha(x), target_length=n,
                                 linked_sha256=linked_helper(packet, addr, symbol, n))
        if len(x) == n:
            mask = {o+i for o, _, _, _ in fields for i in range(4)}
            assert all(i in mask or v == code(addr, n)[i] for i, v in enumerate(x))
            helpers[hex(addr)]["local_equal_outside_fields"] = n - len(mask)
    prior_probe = P.parent / "RE-005-i3912-rmp-action-input/comparison.json"
    model = json.loads(prior_probe.read_text())["details"]["0x36bd1f0"]["calls"]["84"]
    assert model["address"] == VA and model["body"] == body.hex() and "ActionByte" in model["symbol"]
    for i in range(120):
        y = bytearray(body)
        y[i] ^= 1
        try:
            assert placed(y, refs) == native
        except AssertionError:
            continue
        raise ValueError(i)
    for i, (p, k, dest) in enumerate(FIX):
        bad = FIX.copy()
        bad[i] = p, k, dest+1
        assert placed(body, refs, bad) != native
    assert result != code(VA+1, 120) and result != code(VA-1, 120)
    return dict(variants=variants, bindings=FIX, placed=measure(result), helpers=helpers,
                vtable=data.hex(), method=method, literal=obj[literal][0].hex())


with (ROOT / "artifacts/node/115/hl-node").open("rb") as f:
    image = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
assert sha(image) == SHA
native = code(VA, 120)
assert image[0xe3c690:0xe3c698] == struct.pack("<II", 28, 0xe3c694-0xca6ed8)
frames = {hex(a): fde(at, a, n) for at, a, n in [
    (0xe3c690, VA, 120), (0xe02404, 0x36bd1f0, 8959), (0xe3b6ec, 0x3b5f020, 24),
    (0xeccf98, 0x452a050, 16), (0xfdf148, 0x5c4f380, 705), (0xdb6484, 0x3046740, 154)]}
dyn = [(v, k, a) for v, k, a in struct.iter_unpack("<QQq", image[0x6be8:0x6be8+0x163cc8])
       if 0x6472b48 <= v < 0x6472b68 or v == 0x64dfed0]
assert dyn == [(0x6472b60, 8, 0x3b5f020), (0x64dfed0, 8, 0x5c4f380)]
hits = []
for op in (b"\xe8", b"\xe9"):
    pos = 0x1418300
    while (pos := image.find(op, pos, 0x63efa00-4)) >= 0:
        if pos+0x1005+struct.unpack_from("<i", image, pos+1)[0] == VA:
            hits.append((pos+4096, op.hex()))
        pos += 1
assert hits == [(0x36bd243, "e8")]
assert code(0x2f988da, 14) == bytes.fromhex("0fb67500488d7c2430e8") + struct.pack("<i", 0x36bd1f0-0x2f988e8)
caller = code(0x36bd1f0, 98)
for i, addr, text in [(13, 0x45a144, b"type"), (40, 0x79da77, b"internally tagged enum Action")]:
    assert caller[i:i+3] == b"\x48\x8d\x05" and 0x36bd1f0+i+7+struct.unpack_from("<i", caller, i+3)[0] == addr
    assert image[addr:addr+len(text)] == text
old = P.parent / "RE-002-i3929-harness-same-extent-wave3"
row, = [r for r in json.loads((old/"census.json").read_text())["records"] if r["start"] == VA]
prior = (old/"bodies.bin").read_bytes()[row["source_offset"]:row["source_offset"]+120]
assert row["target_body_sha256"] == sha(native) and row["source_body_sha256"] == sha(prior)
assert [(r["offset"], r["kind"], r["width"], r["addend"]) for r in row["relocations"]] == [(p,k,4,-4) for p,k,_ in FIX]
assert measure(prior)["fixed_diff"] == [8, 10, 11, 21, 28] and row["end"] == VA+120
assert caller[72:88] == bytes.fromhex("488d9424380100004c89f7e818d54a00")
assert caller[36:40] == struct.pack("<I", 4) and caller[63:67] == struct.pack("<I", 29)
print(P.name, SHA, hex(VA), "prior", row["id"], measure(prior)["fixed_diff"], flush=True)
first = compare("first")
assert first == compare("second")
doc = dict(target_sha256=SHA, start=VA, end=VA+120, target=native.hex(), frames=frames,
           relative=dyn, direct_hits=hits, caller=caller.hex(), prior_id=row["id"], prior=measure(prior), **first)
path = P / "records.json"
out = json.dumps(doc, indent=2, sort_keys=True) + "\n"
if sys.argv[1:] == ["--write"]:
    path.write_text(out)
assert path.read_text() == out
for k, v in first["variants"].items():
    print(k, v["raw_equal"], "/120 raw, fixed differences", v["fixed_diff"])
print("two builds agree; placed 120/120; rejected 120 mutations, 5 wrong placements, 2 start shifts, short body and missing RELA")
