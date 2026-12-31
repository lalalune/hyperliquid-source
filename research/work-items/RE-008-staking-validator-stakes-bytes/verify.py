"""RE-008 #3928. Compare CValidatorStakes' trailing default and map cleanup."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-008-staking-epoch-bytes"))
from check import GOT, sha, state, unwind, visitors, writers

START = 0x2fd5ee0
END = 0x2fd619d
CALLS = {
    58: ("invalid_length", 0x2f7fe90),
    88: ("OptionVisitor", 0x380b0a0),
    230: ("L1Map", 0x3600710),
    387: ("BTreeSet", 0x3805570),
    626: ("dying_next", 0x3908d80),
    683: ("drop_in_placeI", 0x300e520),
    691: ("_Unwind_Resume", 0x63f0a50),
}


def load(folder):
    objects = [state.Obj(p) for p in sorted((folder/"objects").glob("*.o"))]
    funcs = {fn[0]: fn for obj in objects for fn in obj.funcs}
    defs = {s.name: (obj, s) for obj in objects for s in obj.st.iter_symbols()
            if s.name and isinstance(s["st_shndx"], int)}
    pair, = [(obj, fn) for obj in objects for fn in obj.funcs
             if all(k in fn[0] for k in ("CValidatorStakes", "visit_seq", "SeqDeserializer", "Copied", "rmp_serde"))]
    return pair, funcs, defs


def data(t, obj, sym, defs, funcs, x):
    if x in (44, 177):
        i = sym["st_shndx"]
        kind, ref, add = obj.relocs[i][0]
        assert kind == 1
        j, pos, _ = obj.referent(ref, add)
        text = b"struct CValidatorStakes with 3 elements"
        dst = 0x64647a0
        assert obj.bytes(i) == t.read(dst, 16) == struct.pack("<QQ", 0, len(text))
        assert obj.bytes(j)[pos:pos+len(text)] == t.read(t.rel[dst], len(text)) == text
        return dst, dict(literal=text.decode(), at=hex(t.rel[dst]))
    # Same Expected vtable and checked-add Location as the EpochState reader.
    from check import check_data
    field, dst = {51: (48, 0x64624d0), 184: (48, 0x64624d0),
                  649: (517, 0x6473f88), 662: (530, 0x6473f88)}[x]
    return dst, check_data(t, obj, sym, defs, funcs, field, dst)


def compare(t, folder):
    (obj, (symbol, code, fields, section, pos)), funcs, defs = load(folder)
    assert t.fde[START] == END and t.read(END, 1) == b"\xcc"
    assert pos == 0 and len(code) == END - START
    parent, site = 0x33a7340, 0x33a8104
    assert t.fde[parent] == 0x33a9426
    op = writers.tracker.instructions(t, parent)[site]
    assert op.bytes[0] == 232 and visitors.rel(t, site+1) == START
    native = t.read(START, len(code))
    ops = writers.tracker.instructions(t, START)
    assert (ops[0x2fd5f17].op_str, ops[0x2fd5f9c].op_str) == ("esi, esi", "esi, 1")
    assert ops[0x2fd604d].op_str == "0x2fd607a" and ops[0x2fd607a].mnemonic == "xorps"
    assert ops[0x2fd607d].op_str == "eax, eax"
    assert ops[0x2fd6116].op_str == "r15, 3" and ops[0x2fd611a].op_str == "rsi, [r15 + r15*4]"
    operands = [i.address+i.size-4-START for i in ops.values()
                if i.mnemonic == "call" or "rip" in i.op_str]
    assert operands == [x for x, *_ in fields] and len(fields) == 17
    rows = writers.masks(fields, code)
    hits = [a for a in t.bylen[701] if visitors.matches(code, t.read(a, 701), rows)]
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
                assert match == (target != 0x3908d80)
                helpers[hex(target)] = dict(compiled=len(b), target=len(actual), masked_equal=match,
                                             compiled_sha256=sha(b), target_sha256=sha(actual))
            else:
                assert name in ("sdallocx", "_Unwind_Resume")
        assert visitors.rel(t, START+x) == dst
        struct.pack_into("<i", placed, x, dst + add - START - x)
        row.update(destination=hex(dst), symbol=name)
    assert placed == native and len(helpers) == 8
    swapped = placed.copy()
    for x, y in ((88, 387), (387, 88)):
        struct.pack_into("<i", swapped, x, CALLS[y][1] - 4 - START - x)
    assert swapped != native
    assert not visitors.matches(code[:-1], native, rows)
    for shift in (-1, 1):
        assert not visitors.matches(code, t.read(START+shift, len(code)), rows)
    for r in rows:
        assert not visitors.matches(code, native, [m for m in rows if m != r])
    mask = {q for x, *_ in fields for q in range(x, x+4)}
    assert len(mask) == 68
    for i in range(len(code)):
        corrupt = placed.copy()
        corrupt[i] ^= 1
        assert corrupt != native and visitors.matches(code, corrupt, rows) == (i in mask)
    return code, dict(start=START, end=END, caller=hex(parent), call=hex(site), raw=native.hex(),
                      symbol=symbol, source_offset=0, source_body_sha256=sha(code),
                      raw_equal=sum(x == y for x, y in zip(code, native)), target_body_sha256=sha(native),
                      placed_sha256=sha(placed), relocations=rows, helpers=helpers,
                      candidates=len(t.bylen[701]), unwind=unwind(t, START, obj, section))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=3, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = state.Target()
    code, record = compare(t, args.builds[0])
    assert (code, record) == compare(t, args.builds[1])
    _, control, fields, _, _ = load(args.builds[2])[0][1]
    assert len(control) == t.fde[0x184f210] - 0x184f210 == 577
    assert visitors.matches(control, t.read(0x184f210, 577), writers.masks(fields, control))
    assert not visitors.matches(control, t.read(START, 701), writers.masks(fields, control))
    report = dict(target_sha256=state.SHA, records=[record], without_rows=control.hex())
    for file, content in [("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", code)]:
        if args.write:
            (HERE/file).write_bytes(content)
        assert (HERE/file).read_bytes() == content
        print(file, sha(content))
    print("Linux x86-64 node #115", state.SHA)
    print(hex(START), record["raw_equal"], "raw / 701, 633/633 outside 17 fields, 701 placed")
    print("Two builds agree. Without rows: 577 bytes matching 0x184f210 outside fields. Swapped visitors, shifts, truncation, field and bit controls passed.")
