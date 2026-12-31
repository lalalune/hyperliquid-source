"""RE-008 #3928. Compare the shared MessagePack newtype reader from the proposal key path."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(Path("research/work-items/RE-008-staking-json-state").resolve()))
from census import masks, sha, state, tracker, unwind, visitors

START = 0x17c73a0
DEST = {0x70: 0x1a03ff0, 0x135: 0x641ccb0, 0x171: 0x641ccb0,
        0x1a6: 0x49eaac, 0x2cc: 0x26f9d30}


def chain(t, a0):
    result = []
    paths = ((
        (0x182ac30, 0x1830022, 0x182b92f, 0x1c00f20),
        (0x1c00f20, 0x1c01739, 0x1c01055, 0x27cb1b0),
        (0x27cb1b0, 0x27cb661, 0x27cb292, START),
    ), (
        (0x2fb0a00, 0x2fb5e4c, 0x2fb1595, 0x322d850),
        (0x322d850, 0x322e069, 0x322d985, 0x3764c00),
        (0x3764c00, 0x37650f1, 0x3764ce2, 0x2f52fa0),
    ))
    for a, end, site, dst in paths[int(a0 != START)]:
        assert t.fde[a] == end
        ops = tracker.instructions(t, a)
        assert ops[site].bytes[0] == 232 and visitors.rel(t, site+1) == dst
        result.append(dict(caller=hex(a), end=hex(end), site=hex(site), target=hex(dst),
                           raw=ops[site].bytes.hex()))
    assert ops[site-18].op_str == "ecx, 8" and ops[site-7].op_str.startswith("rdx, [rip")
    assert visitors.rel(t, site-4) == 0x459370 and t.read(0x459370, 8) == b"L1TxHash"
    return result


def data(t, a, obj, section, sym, dst, ops):
    i, p, _ = obj.referent(sym, 0)
    raw = obj.bytes(i)
    assert p == 0
    if dst in (0x641ccb0, 0x64622f0):
        assert raw == t.read(dst, 24) == struct.pack("<QQQ", 0, 27, 37)
        k, text, add = obj.relocs[i][0]
        j, offset, _ = obj.referent(text, add)
        assert k == 1 and t.rel[dst] == (0x5c8728 if a == START else 0x7930c4)
        literal = obj.bytes(j)[offset:offset+27]
        assert literal == t.read(t.rel[dst], 27) == b"failed to fill whole buffer"
        return dict(text=literal.decode(), string_va=hex(t.rel[dst]), descriptor=raw.hex())
    assert dst in (0x49eaac, 0x649b9c) and raw == bytes(72) and len(obj.relocs[i]) == 18
    labels = []
    for x in range(0, 72, 4):
        k, branch, add = obj.relocs[i][x]
        assert k == 2 and branch["st_shndx"] == section
        label = a + branch["st_value"] + add - x
        assert label in ops
        labels.append(label)
    placed = struct.pack("<18i", *(v-dst for v in labels))
    assert placed == t.read(dst, 72)
    return dict(labels=list(map(hex, labels)), placed=placed.hex())


def extension(t, funcs, obj, body, rels, dst):
    """Resolve visit_seq and compare the three immediate Rust referents."""
    if dst == 0x26f9d30:
        byte, vtable, fmt, error = 0x17f9830, 0x64366f0, 0x26a1990, 0x17fbb40
    else:
        byte, vtable, fmt, error = 0x2f7d8c0, 0x647afe0, 0x3f14650, 0x2f7fe90
    expected = {
        0x83: (9, "8grow_one", 0x64df688),
        0xaf: (4, "16PrimitiveVisitor", byte),
        0x13e: (9, "memcpy", 0x64df508),
        0x159: (9, "_rjem_sdallocx", 0x64df4a0),
        0x178: (2, "anon.", vtable),
        0x183: (4, "14invalid_length", error),
        0x1ae: (9, "_rjem_sdallocx", 0x64df4a0),
        0x1b6: (4, "_Unwind_Resume", 0x63f0a50),
    }
    assert t.rel[0x64df688] == 0x141e080 and t.rel[0x64df4a0] == 0x635de30
    off, size = t.sec[".rela.dyn"][1:3]
    (_, info, add), = [r for r in struct.iter_unpack("<QQq", t.raw[off:off+size]) if r[0] == 0x64df508]
    assert (info & 0xffffffff, add) == (6, 0)
    string, = struct.unpack_from("<I", t.raw, t.sec[".dynsym"][1]+24*(info >> 32))
    assert t.read(t.sec[".dynstr"][0]+string, 7) == b"memcpy\0"
    assert t.read(0x63f0a50, 2) == b"\xff\x25"
    ops = tracker.instructions(t, dst)
    assert ops[dst+0xcf].mnemonic == "call" and ops[dst+0xcf].op_str == "r14"
    assert ops[dst+0x80].op_str.startswith("r14, qword ptr [rip")
    edges = []
    nested = {}
    placed = bytearray(body)
    assert [x for x, *_ in rels] == list(expected)
    for x, k, s, z in rels:
        kind, tag, va = expected[x]
        assert k == kind and z == -4 and tag in s.name
        assert visitors.rel(t, dst+x) == va
        edges.append(dict(offset=x, symbol=s.name, destination=hex(va)))
        struct.pack_into("<i", placed, x, va+z-dst-x)
        if va == vtable:
            i, p, _ = obj.referent(s, 0)
            assert p == 0 and obj.bytes(i) == t.read(va, 32) == struct.pack("<4Q", 0, 24, 8, 0)
            kind, s, add = obj.relocs[i][24]
            assert kind == 1 and add == 0 and "8Expected3fmt" in s.name
            assert t.rel[va+24] == fmt
            va = fmt
        if va in (byte, error, fmt):
            _, (_, code, fields, _, pos) = funcs[s.name]
            native = t.read(va, t.fde[va]-va)
            rows = masks(fields, code)
            assert pos == 0 and visitors.matches(code, native, rows)
            nested[hex(va)] = dict(symbol=s.name, length=len(code), source_sha256=sha(code),
                                   target_sha256=sha(native), fields=rows)
    assert placed == t.read(dst, len(body)) and len(nested) == 3
    return dict(placed_sha256=sha(placed), edges=edges, nested=nested,
                grow=hex(t.rel[0x64df688]), free=hex(t.rel[0x64df4a0]), memcpy_dynsym=info >> 32)


def helper(t, funcs, name, dst):
    obj, (_, body, rels, sec, pos) = funcs[name]
    native = t.read(dst, t.fde[dst]-dst)
    rows = [dict(offset=x, width=4, kind=k, addend=z) for x, k, s, z in rels]
    ok = visitors.matches(body, native, rows)
    row = dict(target=hex(dst), source_bytes=len(body), target_bytes=len(native),
               source_sha256=sha(body), target_sha256=sha(native), masked_equal=ok, fields=rows)
    assert pos == 0
    if dst in (0x26f9d30, 0x3fbbb50):
        assert "9visit_seq" in name and "ExtDeserializer" in name
        assert len(body) == 442 and ok
        row["unwind"] = visitors.unwind(t, dst, obj, sec)
        row.update(extension(t, funcs, obj, body, rels, dst))
    else:
        assert "9any_inner" in name and not ok and (len(body), len(native)) == (2077, 2078)
        assert body[0xa5] == 232 and native[0xa5:0xa7] == b"\xff\x15"
        x, k, sym, z = rels[1]
        label = sym.name or obj.sections[sym["st_shndx"]].name.removeprefix(".text.")
        assert (x, k, z) == (0xa6, 4, -4) and "7any_num" in label
        slot = visitors.rel(t, dst+0xa7)
        assert slot == 0x64dff00 and t.rel[slot] == 0x14b6e30
        row.update(got=hex(slot), pointee=hex(t.rel[slot]), call_symbol=label,
                   numeric_source=len(funcs[label][1][1]), numeric_target=t.fde[t.rel[slot]]-t.rel[slot])
    return row


def compare(t, funcs, a):
    def reader(key):
        pair, = [pair for n, pair in funcs.items()
                 if "26deserialize_newtype_struct" in n and key in n and "13ReadRefReader" in n]
        return pair

    obj, (symbol, code, fields, sec, pos) = reader("8L1TxHash")
    native = t.read(a, 847)
    assert pos == 0 and t.fde[a] == a+len(code) == a+847 and t.read(a+847, 1) == b"\xcc"
    assert reader("10AbciDigest")[1][1] == code
    control = reader("7Address")[1][1]
    assert len(control) == 821
    rows = masks(fields, code)
    hits = sorted(v for v in t.bylen[847] if visitors.matches(code, t.read(v, 847), rows))
    assert hits == [START, 0x2f52fa0, 0x479ba60]
    ops = tracker.instructions(t, a)
    operands = [q.address+q.size-4-a for q in ops.values() if q.mnemonic == "call" or "rip" in q.op_str]
    assert operands == list(DEST) == [x for x, *_ in fields]
    assert ops[a+13].op_str == "rcx, 0xa" and b"_ExtStru" in native[:32]
    assert native[0x54:0x5d] == native[0x2b0:0x2b9] == bytes.fromhex("48c744244020000000")
    targets = list(DEST.values()) if a == START else [0x32e36c0, 0x64622f0, 0x64622f0, 0x649b9c, 0x3fbbb50]
    placed = bytearray(code)
    helpers = []
    for row, (x, k, s, z), dst in zip(rows, fields, targets, strict=True):
        label = s.name or obj.sections[s["st_shndx"]].name
        if k == 4:
            assert x in (0x70, 0x2cc) and "deserialize_check_len" in label
            helpers.append(helper(t, funcs, label, dst))
        else:
            assert k == 2
            row.update(data(t, a, obj, sec, s, dst, ops))
        assert visitors.rel(t, a+x) == dst
        row.update(symbol=label, destination=hex(dst))
        struct.pack_into("<i", placed, x, dst+z-a-x)
    assert placed == native
    for i in range(len(rows)):
        assert not visitors.matches(code, native, rows[:i]+rows[i+1:])
    assert not visitors.matches(code[:-1], native, rows)
    for shift in (-1, 1):
        assert not visitors.matches(code, t.read(a+shift, 847), rows)
    wrong = placed.copy()
    struct.pack_into("<i", wrong, 0x70, targets[-1]-4-a-0x70)
    assert visitors.matches(code, wrong, rows) and wrong != native
    masked = {x+i for x, *_ in fields for i in range(4)}
    assert len(masked) == 20
    for i in range(847):
        wrong = placed.copy()
        wrong[i] ^= 1
        assert wrong != native and visitors.matches(code, wrong, rows) == (i in masked)
    return code, dict(start=a, end=t.fde[a], symbol=symbol, source_offset=0, raw=native.hex(),
                      target_body_sha256=sha(native), source_body_sha256=sha(code), placed_sha256=sha(placed),
                      raw_equal=sum(x == y for x, y in zip(code, native)), relocations=rows,
                      helpers=helpers, caller_path=chain(t, a), unwind=unwind(t, a, obj, sec),
                      candidates=len(t.bylen[847]), hits=list(map(hex, hits)), address_control=control.hex())


def build(t, folder):
    objs = [state.Obj(p) for p in sorted(folder.glob("proposal_key.proposal_key.*.rcgu.o"))]
    funcs = {fn[0]: (obj, fn) for obj in objs for fn in obj.funcs}
    code, row = compare(t, funcs, START)
    other, twin = compare(t, funcs, 0x2f52fa0)
    assert code == other
    return code, dict(target_sha256=state.SHA, records=[row], twin=twin)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = state.Target()
    code, report = build(t, args.builds[0])
    assert (code, report) == build(t, args.builds[1])
    print("RE-008 #3928 node #115", state.SHA)
    for rec in [report["records"][0], report["twin"]]:
        print(hex(rec["start"]), rec["raw_equal"], "raw, 827/827 unmasked, 847 placed, FDE", rec["unwind"]["fde"])
        for h in rec["helpers"]:
            print(h["target"], h["source_bytes"], "vs", h["target_bytes"], "masked equal", h["masked_equal"])
    print("Both 442-byte extension helpers placed. Three nested bodies per copy agree outside fields.")
    print("Two builds agree. Address 821. AbciDigest body equal. Wrong edge, omitted fields, shifts, truncation, bit flips rejected.")
    for filename, content in [("bodies.bin", code), ("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())]:
        if args.write:
            (HERE/filename).write_bytes(content)
        assert (HERE/filename).read_bytes() == content
        print(filename, sha(content))
