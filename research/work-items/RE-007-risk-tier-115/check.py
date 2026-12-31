"""RE-007 #3916. Replay the tier cell, code and unwind bindings from ELF objects."""
# SPDX-License-Identifier: MIT
from collections import defaultdict
import json
from pathlib import Path
import struct
import sys

if not __debug__:
    raise RuntimeError("assertions required")

HERE = Path(__file__).resolve().parent
PRIOR = Path("research/work-items/RE-007-risk-builtin-tier-aligned")
sys.path.insert(0, str(PRIOR))
# Reuse the earlier loop, iterator, landing pad and direct helper checks unchanged.
from compare import CELL, EDGES, END, VA, ELFFile, build, compare, dest, schedules, sha, u
from byte_progress import compare_data

assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FDE, CIE, LSDA = 0x121f74c, 0x103d604, 0x2d0f80
EMPTY, LOCATION, PATH = 0x458820, 0x646ebc0, 0x43a956
PERSONALITY, RESUME = 0x64efa28, 0x63f0a50
# Prior placements from RE-007-risk-builtin-tier-callees and the Once cell packet.
DYNAMIC = {
    CELL: VA, LOCATION: PATH, PERSONALITY: 0x5cad7b0, 0x64df4a0: 0x635de30,
    0x64df830: 0x1680c10, 0x64df4c0: 0x1680cab, 0x646ea30: 0x38db280,
    0x64df9f0: 0x5c87d50,
}
NESTED = {
    (0x370dff0, 73): 0x3511390, (0x38f0b50, 119): 0x39077c0,
    (0x3db1bd0, 494): 0x43bd910, (0x43bd910, 96): 0x43bd550,
    (0x3cc5bd0, 47): 0x3d9a120, (0x3cc5bd0, 106): 0x387b360,
    (0x3cc5bd0, 157): 0x4565590, (0x3cc5bd0, 208): 0x4370370,
    (0x4565590, 350): 0x451fd30,
    **{(0x3db1bd0, k): 0x39077c0 for k in (279, 423, 536, 583, 663)},
}


def read(t, section, address, length):
    offset = t._offset(section, address)
    assert t._offset(section, address + length - 1) == offset + length - 1
    return t.data[offset:offset+length]


def target_bindings(t):
    frame = t.frame(VA)
    assert t.fdes[VA] == dict(start=VA, end=END, fde=FDE, cie=CIE, lsda=LSDA)
    assert frame["personality"] == "rust_eh_personality"
    assert min(f["lsda"] for f in t.fdes.values() if (f["lsda"] or 0) > LSDA) == LSDA+52
    # Validate the driver, slot index, indirect initializer call and copy extent.
    assert t.body(0x5c87e3c, 11) == bytes.fromhex("488b7db8488b45b0ff5020")
    assert t.body(0x38db280+66, 7) == bytes.fromhex("ff13ba00200000")
    assert dest(t.body(0x38db280, 115), 81, 0x38db280) == 0x64df508
    assert t.body(0x3c4315d, 5) == bytes.fromhex("83fa32732f")
    assert dest(t.body(0x3c41b70, 1119), 0x49, 0x3c41b70) == CELL + 50*32
    dynamic = {}
    with open(u.TARGET, "rb") as f:
        elf = ELFFile(f)
        dynsym = elf.get_section_by_name(".dynsym")
        for va, info, add in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
            assert va not in dynamic
            dynamic[va] = (info & 0xffffffff, add)
            if va in DYNAMIC:
                assert info == 8 and add == DYNAMIC[va]
            if va == 0x64df508:
                assert info & 0xffffffff == 6 and dynsym.get_symbol(info >> 32).name == "memcpy"
        assert DYNAMIC.keys() <= dynamic.keys() and dynamic[0x64df508] == (6, 0)
        stub = read(t, ".plt", RESUME, 6)
        assert stub[:2] == b"\xff\x25" and dest(stub, 2, RESUME) == 0x64ee178
        row, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations()
                if r["r_offset"] == 0x64ee178]
        assert row["r_info_type"] == 7 and dynsym.get_symbol(row["r_info_sym"]).name == "_Unwind_Resume"
    return dynamic


def linked(code, fields):
    # Compute S+A-P, L+A-P or GOT(S)+A-P using established placements.
    # The two SIMD loads share one 32-byte object, with addends +12 and -4.
    out = bytearray(code)
    for row, (off, address, label, kind) in zip(fields, EDGES, strict=True):
        symbol = EMPTY if off in (60, 67) else address
        assert (row["offset"], row["kind"], row["width"]) == (off, kind, 4)
        assert label in row["symbol"] and code[off:off+4] == bytes(4)
        assert row["addend"] == (12 if off == 60 else -4)
        struct.pack_into("<i", out, off, symbol + row["addend"] - (VA + off))
    return bytes(out)


def unwind(o, sec, t):
    # Resolve the actual object FDE's two PC32 fields, CIE backlink and personality.
    f = o.frame(sec, 0)
    i, pos, end, (raw_cie, cie), back = o._sites[sec, 0]
    fields = o.relocations(i)
    raw = o.section(i)[pos:end]
    assert len(raw) == 92 and cie["augmentation"] == "zPLR"
    assert {k-pos for k in fields if pos <= k < end} == {8, 17}
    assert o.place(fields[pos+8]) == (sec, 0)
    ls, start = o.place(fields[pos+17])
    table = o.section(ls)
    assert o.section_name(ls).startswith(".gcc_except_table.") and start == 0
    assert not o.relocations(ls) and len(f["lsda"]) == 49 and table == f["lsda"] + bytes(3)
    assert struct.unpack_from("<I", raw, 4)[0] == pos + 4 - back
    placed = bytearray(raw)
    struct.pack_into("<I", placed, 4, FDE + 4 - CIE)
    for at, name in [(8, VA), (17, LSDA)]:
        assert raw[at:at+4] == bytes(4)
        struct.pack_into("<i", placed, at, name - (FDE + at))
    assert placed == t._record_bytes(FDE)
    ref, displacement = o.place(fields[back+19])
    assert displacement == 0 and o.section(ref) == bytes(8)
    (off, (kind, idx, add)), = o.relocations(ref).items()
    assert (off, kind, add, o.symbol(idx)) == (0, 1, 0, "rust_eh_personality")
    assert raw_cie[19:23] == bytes(4)
    applied = bytearray(raw_cie)
    struct.pack_into("<i", applied, 19, PERSONALITY - (CIE + 19))
    assert applied == t._record_bytes(CIE)
    return table, bytes(placed), dict(fde=raw, cie=raw_cie, linked_cie=bytes(applied))


def evidence(folder, t, dynamic, raw):
    code, frame, routes, fields, helpers = build(folder, t, raw)
    stats = compare(code, raw, fields)
    assert stats["relocation_qualified"] and stats["raw_equal_bytes"] == 1398
    assert stats["equal_non_relocation_bytes"] == 1394 and linked(code, fields) == raw
    units = [u.Object(p.read_bytes()) for p in sorted(folder.glob("init.margin.*.rcgu.o"))]
    names = defaultdict(set)
    for obj in units:
        for k, (_, _, section, start, _) in enumerate(obj.syms):
            if 0 < section < len(obj.sh) and not start:
                names[obj.symbol(k)].add((obj, section))

    def resolve(obj, idx):
        _, _, section, start, _ = obj.syms[idx]
        assert not start
        if section:
            return obj, section
        pair, = names[obj.symbol(idx)]
        return pair

    (owner, cell), = [(o, s) for o in units for s in range(len(o.sh))
                      if o.section_name(s).startswith(".data._ZN6margin8BUILTINS")]
    value = owner.section(cell)
    assert value == bytes(8192) + struct.pack("<Q", 3)
    (at, (kind, idx, add)), = owner.relocations(cell).items()
    assert (at, kind, add) == (0, 1, 0)
    o, sec = resolve(owner, idx)
    assert o.section(sec) == code
    rel = o.relocations(sec)
    row, source = resolve(o, rel[60][1])
    empty = row.section(source)
    assert not row.relocations(source) and empty == struct.pack("<4Q", 0, 8, 0, 0)
    diag, loc = resolve(o, rel[1391][1])
    location = diag.section(loc)
    assert location == read(t, ".data.rel.ro", LOCATION, 24)
    assert struct.unpack("<QQII", location) == (0, 95, 600, 48)
    (at, (kind, idx, add)), = diag.relocations(loc).items()
    assert (at, kind) == (0, 1) and add >= 0
    # The filename is a nonzero-offset symbol in a merged string section.
    _, _, s, offset, extent = diag.syms[idx]
    assert s and add + 95 <= extent
    origin = diag.section(s)[offset+add:offset+add+95]
    assert origin == read(t, ".rodata", PATH, 95) and origin.endswith(b"/collections/btree/navigate.rs")
    tables, fde, encodings = unwind(o, sec, t)
    pieces = [
        (".data", CELL, value, [dict(offset=0, width=8, kind=8, addend=VA)]),
        (".rodata", EMPTY, empty, []),
        (".gcc_except_table", LSDA, tables, []),
        (".eh_frame", FDE, fde, []),
    ]
    data, ranges = bytearray(), []
    for section, address, piece, fixups in pieces:
        target = read(t, section, address, len(piece))
        score = compare_data(piece, target, fixups, dynamic, address)
        assert score["raw_equal"]
        ranges.append(dict(section=section, address=address, size=len(piece), offset=len(data),
                           body_sha256=sha(piece), relocations=fixups, comparison=score))
        data.extend(piece)
    children = nested(o, sec, t, resolve)
    record = dict(start=VA, end=END, target_sha256=u.SHA256, target_body_sha256=sha(raw),
                  source_body_sha256=sha(code), comparison=stats, relocations=fields,
                  node_frame=t.frame(VA), object_frame=frame, protected_calls=routes,
                  unwind_input=encodings, data=ranges, diagnostic_path=origin.decode(),
                  direct=helpers, nested=children)
    return code, bytes(data), record


def nested(obj, sec, t, resolve):
    # Follow the five Rust calls through their PLT32 symbols. The six edges to
    # dying_next must all name the same definition, even though twins exist.
    queue = [(address, resolve(obj, obj.relocations(sec)[k][1]))
             for k, address, _, kind in EDGES if kind == 4 and address != RESUME]
    seen, edges, report = {}, {}, {}
    while queue:
        va, pair = queue.pop()
        if va in seen:
            assert seen[va] == pair
            continue
        assert pair not in seen.values()
        seen[va] = pair
        o, s = pair
        body = o.section(s)
        assert any((j, off, size) == (s, 0, len(body)) for _, j, off, size in o.functions())
        raw = t.body(va, t.fdes[va]["end"] - va)
        frame = o.frame(s, 0)
        assert frame["range"] == len(body)
        row = dict(source_length=len(body), target_length=len(raw), source=sha(body),
                   target=sha(raw), unwind_diff=u.differences(frame, t.frame(va)))
        if va in NESTED.values():
            report[hex(va)] = row
        if va == 0x387b360:
            assert (len(body), len(raw)) == (688, 394) and "range" in row["unwind_diff"]
            continue
        assert not row["unwind_diff"]
        fields = []
        for off, (kind, i, add) in sorted(o.relocations(s).items()):
            name = o.symbol(i)
            assert kind in (2, 4, 9) and body[off:off+4] == bytes(4)
            address = dest(raw, off, va)
            if kind == 4:
                assert body[off-1] == raw[off-1] == 0xe8 and add == -4
                if name == "_Unwind_Resume":
                    assert address == RESUME
                else:
                    edges[va, off] = address
                    assert NESTED[va, off] == address
                    queue.append((address, resolve(o, i)))
            fields.append(dict(offset=off, kind=kind, addend=add, width=4, destination=hex(address)))
        score = compare(body, raw, fields)
        assert score["relocation_qualified"]
        if va in NESTED.values():
            row.update(comparison=score, fields=fields)
    assert edges == NESTED and len(seen) == 14 and len(report) == 9
    return report


def flip(blob, offset):
    b = bytearray(blob)
    b[offset] ^= 1
    return bytes(b)


def controls(code, raw, data, record, dynamic):
    fields = record["relocations"]
    for k in [0x21f, 0x233, 0x3e4, 0x116, 0x1d7, 0x1f1, 0x522]:
        assert not compare(flip(code, k), raw, fields)["relocation_qualified"]
        print("rejected non-relocation bit flip", hex(k))
    for field in fields:
        bad = flip(raw, field["offset"])
        assert compare(code, bad, fields)["relocation_qualified"] and linked(code, fields) != bad
    print("rejected 14 shifted operands after all passed masking")
    for item in record["data"]:
        off, size, addr = item["offset"], item["size"], item["address"]
        src = data[off:off+size]
        k = {CELL: 8192, EMPTY: 8, LSDA: 12, FDE: 17}[addr]
        assert not compare_data(flip(src, k), src, item["relocations"], dynamic, addr)["raw_equal"]
        print("rejected", item["section"], "bit flip", hex(addr + k))
    cell = data[:8200]
    try:
        compare_data(cell, cell, [dict(offset=0, kind=8, addend=VA+1)], dynamic, CELL)
    except ValueError as exc:
        assert "authenticated .rela.dyn entry" in str(exc)
        print("rejected incorrect initializer addend despite equal stored bytes")
    else:
        raise AssertionError("bad initializer pointer")


def main(folder):
    t = u.load_target()
    raw = t.body(VA, END - VA)
    dynamic = target_bindings(t)
    before, frame, _, fields, _ = build(folder/"prior", t, raw)
    assert before == (PRIOR/"initializer.bin").read_bytes()
    prior = compare(before, raw, fields)
    assert len(prior["non_relocation_difference_offsets"]) == 19
    groups = schedules(raw, before, frame, fields)
    result = evidence(folder/"a", t, dynamic, raw)
    assert result == evidence(folder/"b", t, dynamic, raw)
    code, data, record = result
    record.update(prior=prior, prior_source=sha(before))
    diff = [i for i, (a, b) in enumerate(zip(code, before, strict=True)) if a != b]
    assert diff == prior["non_relocation_difference_offsets"]
    print("RE-007 #3916 risk node #115", u.SHA256, hex(VA), hex(END))
    print("prior", sha(before), prior)
    print("builds A and B", sha(code), record["comparison"])
    for group in groups:
        lo, hi = group["start"], group["end"]
        assert code[lo:hi] == raw[lo:hi]
        print("instruction order", hex(lo), before[lo:hi].hex(), "->", code[lo:hi].hex(),
              group["node_ops"])
    for field in record["relocations"]:
        print("RELA", field["offset"], field["kind"], field["addend"], field["symbol"],
              field["destination"], field["operand"])
    placed = linked(code, record["relocations"])
    print("placed / target", sha(placed), sha(raw), len(placed))
    print("protected calls", record["protected_calls"])
    for r in record["data"]:
        print("data", r["section"], hex(r["address"]), r["size"], r["body_sha256"], r["relocations"])
    for group in ("direct", "nested"):
        for where, item in sorted(record[group].items()):
            if "comparison" in item:
                score = item["comparison"]
                print(group, where, "matched except operands", score["bytes"], score["raw_equal_bytes"],
                      score["non_relocation_bytes"], "unwind equal")
            else:
                print(group, where, "unequal extents", item)
    controls(code, raw, data, record, dynamic)
    return {"initializer.bin": code, "data.bin": data, "placed.bin": placed,
            "records.json": (json.dumps(record, indent=2, default=bytes.hex, sort_keys=True)+"\n").encode()}


if __name__ == "__main__":
    for name, content in main(Path(sys.argv[1])).items():
        if "--write" in sys.argv:
            (HERE/name).write_bytes(content)
        assert (HERE/name).read_bytes() == content, name
