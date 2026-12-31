"""Static validator map and alternate tuple route, #115 ELF VAs."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-008-staking-json-state")
from census import sha, state, tracker, visitors

MAP = 0x2789b10
KEY, VALUE, PAIR = 0x17bf4a0, 0x1c3e1f0, 0x1b03a10
RULES = {
    0x1ad4790: ("9any_inner", "11Delegations", "9___Visitor"),
    0x1965470: ("9any_inner", "4Rows", "10CValidator", "14ValidatorState"),
    PAIR: ("9any_inner", "12TupleVisitor", "10CValidator", "14ValidatorState"),
    VALUE: ("9any_inner", "14ValidatorState", "9___Visitor"),
    KEY: ("_10CValidatorNt", "9___Visitor", "deserialize_newtype_struct"),
    0x26a13d0: ("12TupleVisitor", "10CValidator", "14ValidatorState", "8Expected3fmt"),
}
EDGES = [(0x182ac30, 0x182b7ab, 0x1ad4790), (0x1ad4790, 0x1ad4a53, 0x1965470),
         (0x1965470, 0x19655a5, MAP), (0x1965470, 0x1965653, 0x27d88d0),
         (0x27d88d0, 0x27d89ab, PAIR), (PAIR, 0x1b03be5, KEY), (PAIR, 0x1b03cb3, VALUE),
         (MAP, MAP+0x11b, KEY), (MAP, MAP+0x151, VALUE),
         (MAP, MAP+0x2cc, 0x2da9a70), (0x27d88d0, 0x27d8aa1, 0x2da9a70)]
METHOD = ("4Rows", "10CValidator", "14ValidatorState", "9visit_map", "9MapAccess")
GOT = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64e6500: 0x43bbb80,
       0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}
TARGETS = [
    (0x64df480, "_rjem_malloc"), (0x64df498, "handle_error"),
    (0x5ee141, "CValidator"), (KEY, "10CValidator"), (VALUE, "14ValidatorState"),
    (0x64e6500, "grow_one"), (0x2da9a70, "from_unique_rows"), (0x64df4a0, "_rjem_sdallocx"),
    (0x2470ac0, "15EpochDelegation"), (0x64df4a0, "_rjem_sdallocx"), (0x5f7454, "duplicate key"),
    (0x18bdb30, "6custom"), (0x22fc480, "13drop_in_place"), (0x64df4a0, "_rjem_sdallocx"),
    (0x63f0a50, "_Unwind_Resume"), (0x64df4c0, "panic_in_cleanup"), (0x2776000, "13drop_in_place"),
    (0x64df4c0, "panic_in_cleanup"), (0x2778440, "3Vec"), (0x63f0a50, "_Unwind_Resume"),
    (0x64df4c0, "panic_in_cleanup"),
]


def load(folder, unit):
    file, = folder.glob("x86_64-unknown-linux-gnu/release/deps/alt_state_decode_bin-*."
                        f"alt_state_decode-*.alt_state_decode.*-cgu.{unit:02}.rcgu.o.rcgu.o")
    return state.Obj(file)


def select(obj, tags):
    fn, = [f for f in obj.funcs if all(s in f[0] for s in tags) and "7staking" not in f[0]]
    assert fn[4] == 0
    return fn


def descriptor(t, obj, index, dst, fmt):
    raw = obj.bytes(index)
    assert raw == t.read(dst, len(raw))
    (off, (kind, ref, add)), = obj.relocs[index].items()
    pointer = t.rel[dst + off]
    assert kind == 1 and add == 0
    row = dict(raw=raw.hex(), pointer=hex(pointer))
    if off == 24:
        assert len(raw) == 32 and "8Expected3fmt" in ref.name
        assert (dst, pointer) in [(0x641e6d0, 0x26a13d0), (0x641ce90, 0x5c4f180)]
        if dst == 0x641e6d0:
            assert ref.name == fmt
        row.update(method=ref.name)
    else:
        assert off == 0 and len(raw) in (16, 24)
        i, start, _ = obj.referent(ref, add)
        n, = struct.unpack_from("<Q", raw, 8)
        string = obj.bytes(i)[start:start+n]
        assert len(string) == n and string == t.read(pointer, n)
        row.update(text=string.decode())
        if string.endswith(b"/decode.rs"):
            row.update(location=list(struct.unpack_from("<II", raw, 16)))
    return row


def compare(t, a, obj, fn, fmt, data, blob):
    name, code, fields, sec, _ = fn
    native = t.read(a, t.fde[a]-a)
    rel = [dict(offset=x, width=4, kind=k, addend=d) for x, k, s, d in fields]
    match = visitors.matches
    assert match(code, native, rel), (hex(a), len(code))
    assert not match(code[:-1], native, rel)
    assert not match(bytes([code[0]^1])+code[1:], native, rel)
    counts, bad, _ = state.operand_check(t, obj, fn, a)
    assert not bad, bad
    for j, (x, kind, sym, add) in enumerate(fields):
        assert kind in (2, 4, 9) and code[x:x+4] == bytes(4)
        assert not match(code, native, rel[:j]+rel[j+1:])
        dst = visitors.rel(t, a+x)
        row = rel[j]
        i = sym["st_shndx"]
        row.update(destination=hex(dst), symbol=sym.name or obj.sections[i].name)
        if kind == 9:
            row.update(pointee=hex(t.rel[dst]))
        if kind != 2:
            assert add == -4
            continue
        if not isinstance(i, int):
            if dst == 0x24a7c50:
                assert dst in t.fde and "7Display3fmt" in sym.name
            else:
                literal = {0x5ee141: b"CValidator", 0x5f3edb: b"Wei"}[dst]
                assert t.read(dst, len(literal)) == literal
                row.update(target_literal=literal.decode())
            continue
        if obj.sections[i].name.startswith(".data.rel.ro"):
            entry = descriptor(t, obj, i, dst, fmt)
            assert data.setdefault(hex(dst), entry) == entry
        elif obj.relocs.get(i):
            # The classifier checks every target label until the next subtable.
            start = sym["st_value"] + add + 4
            extent = len(obj.bytes(i))
            end = min([v["addend"]+4 for v, (_, _, s, d) in zip(rel, fields, strict=True)
                       if s["st_shndx"] == i and d+4 > start] + [extent])
            labels = []
            for y in range(start, end, 4):
                k, label, d = obj.relocs[i][y]
                pc = label["st_value"] + d - (y-start)
                assert k == 2 and label["st_shndx"] == sec and 0 <= pc < len(code)
                assert pc == dst + struct.unpack("<i", t.read(dst+y-start, 4))[0] - a
                labels.append(pc)
            row.update(table=labels)
    result = dict(start=a, end=t.fde[a], symbol=name, source_offset=len(blob), source_sha256=sha(code),
                  native_sha256=sha(native), raw_equal=sum(x == y for x, y in zip(code, native, strict=True)),
                  unmasked=len(code)-4*len(rel), fields=rel, counts=counts,
                  unwind=visitors.unwind(t, a, obj, sec))
    blob.extend(code)
    return result


def map_record(t, obj, control, names):
    symbol, body, rel, _, _ = select(obj, METHOD)
    negative = select(control, METHOD)[1]
    end = t.fde[MAP]
    native = t.read(MAP, end-MAP)
    assert (len(native), len(body), len(negative)) == (1234, 1218, 1250)
    assert t.read(end, 1) == b"\xcc" and MAP+1 not in t.fde
    ops = tracker.instructions(t, MAP)
    assert ops[MAP+0x19].op_str == "ebx, 0x4000"
    assert ops[MAP+0x35].op_str == "r15d, 6"
    assert ops[MAP+0xfc].op_str == "ecx, 0xa"
    assert ops[MAP+0x126].op_str == "r14b, 9"
    assert ops[MAP+0x12a].op_str == hex(MAP+0x30c)
    assert ops[MAP+0x19c].op_str == hex(MAP+0x349)
    assert ops[MAP+0x2ea].op_str == hex(MAP+0x430)
    assert ops[MAP+0x3fc].op_str == "rbx" and ops[MAP+0x3bf].op_str.startswith("rbx, qword ptr [rip")
    operands = [q.address + q.size - 4 for q in ops.values() if "rip" in q.op_str or q.bytes[0] == 232]
    refs = []
    for (x, k, sym, d), site, (dst, tag) in zip(rel, operands, TARGETS, strict=True):
        assert d == -4 and body[x:x+4] == bytes(4) and visitors.rel(t, site) == dst
        ref = dict(source=x, target=site-MAP, kind=k, symbol=sym.name or obj.sections[sym["st_shndx"]].name, destination=hex(dst))
        if k == 2:
            i, pos, _ = obj.referent(sym, 0)
            assert obj.bytes(i)[pos:] == tag.encode() == t.read(dst, len(tag))
            ref.update(text=tag)
        else:
            assert tag in ref["symbol"] and k == (9 if dst in GOT else 4)
            if dst in GOT:
                assert t.rel[dst] == GOT[dst]
                ref.update(pointee=hex(GOT[dst]))
            if dst in names:
                assert names[dst] == sym.name
        refs.append(ref)
    hdr = t.sec[".eh_frame_hdr"][0]
    fde = hdr + struct.unpack("<i", t.read(hdr+16+8*t.starts.index(MAP), 4))[0]
    assert visitors.rel(t, fde+8)-4 == MAP and t.read(fde+12, 5) == struct.pack("<IB", len(native), 4)
    sentinel = struct.pack("<Q", (1 << 63)+1)
    counts = [b.count(sentinel) for b in (native, body, negative)]
    assert counts == [4, 1, 4]
    return dict(start=MAP, end=end, fde=hex(fde), lsda=hex(visitors.rel(t, fde+17)-4),
                symbol=symbol, target_body_sha256=sha(native), source_body_sha256=sha(body),
                control_sha256=sha(negative), source_length=len(body), control_length=len(negative),
                sentinel_counts=counts, references=refs), body, negative


def run(t, folder, control):
    objs = {n: load(folder, n) for n in (0, 3, 6)}
    names = {}
    data, helpers = {}, bytearray()
    fmt = select(objs[6], RULES[0x26a13d0])[0]
    records = []
    for addr, tags in RULES.items():
        obj = objs[6 if addr == 0x26a13d0 else 0]
        fn = select(obj, tags)
        names[addr] = fn[0]
        records.append(compare(t, addr, obj, fn, fmt, data, helpers))
    assert len(data) == 10
    assert data["0x641ef60"]["text"] == "struct ValidatorState with 2 elements"
    assert data["0x641ee90"]["text"] == "struct Delegations with 2 elements"
    assert t.read(visitors.rel(t, 0x26a13de), 17) == b"a tuple of size 2"
    item, body, negative = map_record(t, objs[3], control, names)
    names[MAP] = item["symbol"]
    seq = 0x27d88d0
    tags = ("4Rows", "10CValidator", "14ValidatorState", "9visit_seq", "9SeqAccess")
    normal = select(objs[3], tags)
    alternate = select(control, tags)
    assert len(normal[1]) == 927
    assert sha(alternate[1]) == "65c858e4c5c823a285ba89ff79d5df851631c82cba42c851a769262107fbfaa8"
    trial = compare(t, seq, control, alternate, fmt, data, helpers)
    trial.update(build="no constant hoisting", baseline_length=len(normal[1]), baseline_sha256=sha(normal[1]))
    assert normal[0] == alternate[0]
    names[seq] = normal[0]
    records.append(trial)
    # Pair the two paths by their shared callee identities, even when offset order changes.
    shared = {r["destination"]: r["symbol"] for r in item["references"] if r["kind"] != 2}
    shared[hex(PAIR)] = names[PAIR]
    for field in trial["fields"]:
        if field["kind"] == 2:
            assert field["destination"] == "0x5f7454"
        else:
            assert field["symbol"] == shared[field["destination"]], field
    chain = []
    for a, site, dst in EDGES:
        q = tracker.instructions(t, a)[site]
        assert q.bytes[0] == 232 and int(q.op_str, 16) == dst
        if (a in RULES or a == seq) and dst in names:
            r, = [r for r in records if r["start"] == a]
            field, = [m for m in r["fields"] if m["offset"] == site+1-a]
            label = field["symbol"].removeprefix(".text.")
            assert field["kind"] == 4
            if (a, dst) == (PAIR, KEY):
                assert "_4UserNt" in label
                alias, = [fn for fn in objs[0].funcs if fn[0] == label]
                typed = select(objs[0], RULES[KEY])
                assert alias[3:] == typed[3:] and alias[1] == typed[1]
                field.update(alias_of=typed[0])
            else:
                assert label == names[dst], (a, dst, label)
        chain.append([hex(a), hex(site), q.bytes.hex(), hex(dst)])
    report = dict(sha256=state.SHA, records=[item], chain=chain, helpers=records, descriptors=data)
    return report, body, helpers, negative


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for key in ("first", "second", "control"):
        parser.add_argument(key, type=Path)
    parser.add_argument("control2", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = state.Target()
    control = load(args.control, 3)
    report, body, helpers, negative = run(t, args.first, control)
    assert (report, body, helpers, negative) == run(t, args.second, load(args.control2, 3))
    print("Linux x86-64 node #115", state.SHA)
    print("Two builds agree. 0x2789b10 target 1234 source", len(body), "control", len(negative))
    for r in report["helpers"]:
        print(hex(r["start"]), r["end"]-r["start"], "raw", r["raw_equal"], "unmasked", r["unmasked"],
              "relocations", len(r["fields"]), "table entries", sum(len(x.get("table", [])) for x in r["fields"]))
    print("Ten descriptors. Truncation, bit flip and individual missing masks rejected.")
    for filename, data in [("census.json", (json.dumps(report, separators=(",", ":"), sort_keys=True)+"\n").encode()),
                           ("bodies.bin", body), ("helpers.bin", helpers), ("control.bin", negative)]:
        path = HERE / filename
        if args.write:
            path.write_bytes(data)
        assert path.read_bytes() == data
        print(filename, sha(data))
