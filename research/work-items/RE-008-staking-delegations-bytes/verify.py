"""RE-008 #3928. Compare Delegations' two required fields and cleanup path."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-008-staking-epoch-bytes"))
from check import GOT, sha, state, unwind, visitors, writers

START = 0x2fbed60
END = 0x2fbf023
# Keep the user and validator visitor edges distinct despite equal helper sizes.
CALLS = {
    58: ("invalid_length", 0x2f7fe90),
    127: ("UserDelegation", 0x35ff260),
    260: ("ValidatorState", 0x35fe7c0),
    474: ("invalid_length", 0x2f7fe90),
    517: ("BTreeMap", 0x39362c0),
    557: ("drop_in_placeS", 0x452f350),
    568: ("drop_in_placeS", 0x452f350),
    644: ("drop_in_placeS", 0x452f350),
    672: ("_Unwind_Resume", 0x63f0a50),
    689: ("drop_in_placeI", 0x3018260),
    697: ("_Unwind_Resume", 0x63f0a50),
}


def load(folder):
    objects = [state.Obj(p) for p in sorted((folder/"objects").glob("*.o"))]
    funcs = {fn[0]: fn for obj in objects for fn in obj.funcs}
    defs = {s.name: (obj, s) for obj in objects for s in obj.st.iter_symbols()
            if s.name and isinstance(s["st_shndx"], int)}
    pair, = [(obj, fn) for obj in objects for fn in obj.funcs
             if all(k in fn[0] for k in ("Delegations", "visit_seq", "SeqDeserializer", "Copied", "rmp_serde"))]
    return pair, funcs, defs


def data(t, obj, sym, defs, funcs, x):
    if x in (44, 452):
        i = sym["st_shndx"]
        kind, ref, add = obj.relocs[i][0]
        assert kind == 1
        j, pos, _ = obj.referent(ref, add)
        text = b"struct Delegations with 2 elements"
        dst = 0x64644a0
        assert obj.bytes(i) == t.read(dst, 16) == struct.pack("<QQ", 0, len(text))
        assert obj.bytes(j)[pos:pos+len(text)] == t.read(t.rel[dst], len(text)) == text
        return dst, dict(literal=text.decode(), at=hex(t.rel[dst]))
    # Same Expected vtable and checked-add Location as the EpochState twin.
    from check import check_data
    field, dst = {51: (48, 0x64624d0), 459: (48, 0x64624d0),
                  604: (517, 0x6473f88), 617: (530, 0x6473f88)}[x]
    return dst, check_data(t, obj, sym, defs, funcs, field, dst)


def compare(t, folder):
    (obj, (symbol, code, fields, section, pos)), funcs, defs = load(folder)
    assert t.fde[START] == END and t.read(END, 1) == b"\xcc"
    assert pos == 0 and len(code) == END - START
    parent, site = 0x31fa240, 0x31faf8a
    assert t.fde[parent] == 0x31fc139
    op = writers.tracker.instructions(t, parent)[site]
    assert op.bytes[0] == 232 and visitors.rel(t, site+1) == START
    native = t.read(START, len(code))
    ops = writers.tracker.instructions(t, START)
    assert (ops[0x2fbed97].op_str, ops[0x2fbef34].op_str) == ("esi, esi", "esi, 1")
    assert all(ops[q].mnemonic == "imul" and ops[q].op_str.endswith(", 0x38")
               for q in (0x2fbef82, 0x2fbefa5, 0x2fbefed))
    operands = [i.address+i.size-4-START for i in ops.values()
                if i.mnemonic == "call" or "rip" in i.op_str]
    assert operands == [x for x, *_ in fields] and len(fields) == 23
    rows = writers.masks(fields, code)
    hits = [a for a in t.bylen[707] if visitors.matches(code, t.read(a, 707), rows)]
    assert hits == [START]
    placed = bytearray(code)
    helpers = {}
    for row, (x, k, sym, add) in zip(rows, fields):
        name = sym.name or obj.sections[sym["st_shndx"]].name.removeprefix(".text.")
        if k == 2:
            dst, meta = data(t, obj, sym, defs, funcs, x)
            row.update(meta)
        else:
            if k == 4:
                part, dst = CALLS[x]
                assert part in name
                target = dst
            else:
                (dst, target), = [v for key, v in GOT.items() if key in name]
                assert t.rel[dst] == target
                row.update(pointee=hex(target))
            if name in funcs:
                _, b, rr, _, _ = funcs[name]
                actual = t.read(target, t.fde[target]-target)
                match = visitors.matches(b, actual, writers.masks(rr, b))
                assert match == (target not in (0x39362c0, 0x452f350))
                helpers[hex(target)] = dict(compiled=len(b), target=len(actual), masked_equal=match,
                                             compiled_sha256=sha(b), target_sha256=sha(actual))
            else:
                assert name in ("sdallocx", "_Unwind_Resume")
        assert visitors.rel(t, START+x) == dst
        struct.pack_into("<i", placed, x, dst + add - START - x)
        row.update(destination=hex(dst), symbol=name)
    assert placed == native and len(helpers) == 8
    swapped = placed.copy()
    for x, y in ((127, 260), (260, 127)):
        struct.pack_into("<i", swapped, x, CALLS[y][1] - 4 - START - x)
    assert swapped != native
    assert not visitors.matches(code[:-1], native, rows)
    for shift in (-1, 1):
        assert not visitors.matches(code, t.read(START+shift, len(code)), rows)
    for r in rows:
        assert not visitors.matches(code, native, [m for m in rows if m != r])
    mask = {q for x, *_ in fields for q in range(x, x+4)}
    assert len(mask) == 92
    for i in range(len(code)):
        corrupt = placed.copy()
        corrupt[i] ^= 1
        assert corrupt != native and visitors.matches(code, corrupt, rows) == (i in mask)
    return code, dict(start=START, end=END, caller=hex(parent), call=hex(site), raw=native.hex(),
                      symbol=symbol, source_offset=0, source_body_sha256=sha(code),
                      raw_equal=sum(x == y for x, y in zip(code, native)), target_body_sha256=sha(native),
                      placed_sha256=sha(placed), relocations=rows, helpers=helpers,
                      candidates=len(t.bylen[707]), unwind=unwind(t, START, obj, section))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=3, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = state.Target()
    code, record = compare(t, args.builds[0])
    assert (code, record) == compare(t, args.builds[1])
    control = load(args.builds[2])[0][1][1]
    assert len(control) == 596
    report = dict(target_sha256=state.SHA, records=[record], default_import_control=control.hex())
    for file, content in [("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", code)]:
        if args.write:
            (HERE/file).write_bytes(content)
        assert (HERE/file).read_bytes() == content
        print(file, sha(content))
    print("Linux x86-64 node #115", state.SHA)
    print(hex(START), record["raw_equal"], "raw / 707, 615/615 outside 23 fields, 707 placed")
    print("Two builds agree. Default import control 596 bytes. Swapped visitors, shifts, truncation, field and bit controls passed.")
