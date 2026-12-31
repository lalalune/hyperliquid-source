"""Static node #115 EpochState visitor comparison. Never executes the builds."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

from census import HERE

spec = importlib.util.spec_from_file_location("writers", HERE.parent / "RE-008-staking-json-state/census.py")
writers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(writers)
state, sha, visitors = writers.state, writers.sha, writers.visitors
CASES = [
    (0x1802e30, 0x1a44d90, (0x641d070, 0x641ce90, 0x17fbb40, 0x2726270, 0x269f010,
                            0x2473280, 0x24aa0d0, 0x642e2b8, 0x187ef50)),
    (0x2f87300, 0x3056840, (0x6462700, 0x64624d0, 0x2f7fe90, 0x3602a60, 0x3d4f340,
                            0x3934c80, 0x452bde0, 0x6473f88, 0x3006890)),
]
GOT = {"sdallocx": (0x64df4a0, 0x635de30), "panic_const_add_overflow": (0x64df520, 0x1681da0),
       "panic_in_cleanup": (0x64df4c0, 0x1680cab)}


def load(folder):
    objects = [state.Obj(p) for p in sorted((folder/"objects").glob("*.o"))]
    funcs = {fn[0]: fn for obj in objects for fn in obj.funcs}
    defs = {s.name: (obj, s) for obj in objects for s in obj.st.iter_symbols()
            if s.name and isinstance(s["st_shndx"], int)}
    pair, = [(obj, fn) for obj in objects for fn in obj.funcs
             if all(key in fn[0] for key in ("EpochState", "visit_seq", "SeqDeserializer", "Copied", "rmp_serde"))]
    return pair, funcs, defs


def unwind(t, a, obj, section):
    row = visitors.unwind(t, a, obj, section)
    fde = int(row["fde"], 16)
    cie = fde + 4 - int.from_bytes(t.read(fde + 4, 4), "little")
    eh, = [i for i, s in enumerate(obj.sections) if s.name == ".eh_frame"]
    raw = obj.bytes(eh)
    loc, = [p for p, (k, s, add) in obj.relocs[eh].items()
            if k == 2 and s["st_shndx"] == section and add == 0]
    q = loc - 4 - struct.unpack_from("<I", raw, loc-4)[0]
    k, sym, add = obj.relocs[eh][q+19]
    assert (k, sym.name, add) == (2, "DW.ref.rust_eh_personality", 0)
    k, sym, add = obj.relocs[sym["st_shndx"]][0]
    assert (k, sym.name, add) == (1, "rust_eh_personality", 0)
    slot = 0x64efa28
    assert cie == 0x103d604 and t.rel[slot] == 0x5cad7b0
    assert raw[q:q+19] + struct.pack("<i", slot-cie-19) + raw[q+23:q+32] == t.read(cie, 32)
    row.update(cie=hex(cie), personality_slot=hex(slot), personality=hex(t.rel[slot]))
    return row


def check_data(t, obj, sym, defs, funcs, offset, dst):
    if not obj.referent(sym, 0):
        obj, sym = defs[sym.name]
    i, p, _ = obj.referent(sym, 0)
    assert p == 0
    data = obj.bytes(i)
    if offset == 48:
        assert data == t.read(dst, 32) == struct.pack("<4Q", 0, 16, 8, 0)
        kind, method, add = obj.relocs[i][24]
        assert kind == 1 and add == 0 and "Expected3fmt" in method.name
        va = t.rel[dst+24]
        _, code, rel, _, _ = funcs[method.name]
        assert va == 0x5c4f180 and not rel and code == t.read(va, t.fde[va]-va)
        return dict(expected_fmt=hex(va), raw=code.hex())
    kind, ref, add = obj.relocs[i][0]
    assert kind == 1
    j, pos, _ = obj.referent(ref, add)
    size = int.from_bytes(data[8:16], "little")
    text = obj.bytes(j)[pos:pos+size]
    if offset == 41:
        assert data == t.read(dst, 16) and text == t.read(t.rel[dst], size) == b"struct EpochState with 2 elements"
        return dict(literal=text.decode(), at=hex(t.rel[dst]))
    assert offset in (517, 530)
    assert text.endswith(b"/serde_core-1.0.229/src/de/value.rs")
    assert data[16:] == t.read(dst+16, 8) == struct.pack("<II", 1096, 17)
    assert t.read(dst+8, 8) == struct.pack("<Q", 64)
    assert t.read(t.rel[dst], 64).endswith(b"/serde_core/src/de/value.rs")
    return dict(file_suffix="src/de/value.rs", line=1096, column=17, full_path_equal=False)


def compare(t, built, case):
    (obj, (name, body, fields, section, pos)), funcs, defs = built
    a, parent, dests = case
    diag, vtable, invalid, rows, time, tree, drop, location, cleanup = dests
    direct = {"invalid_length": invalid, "4Rows": rows, "5Start": time, "8BTreeMap": tree,
              "drop_in_placeS": drop, "_Unwind_Resume": 0x63f0a50, "drop_in_placeI": cleanup}
    assert pos == 0 and t.fde[a] == a + len(body) == a + 622
    assert t.read(a+622, 1) == b"\xcc" and t.fde[parent] == parent + 6004
    call = parent + 3073
    op = writers.tracker.instructions(t, parent)[call]
    assert op.bytes[0] == 232 and visitors.rel(t, call+1) == a
    target = t.read(a, 622)
    masks = writers.masks(fields, body)
    assert len(fields) == 20 and visitors.matches(body, target, masks)
    operands = [i.address+i.size-4-a for i in writers.tracker.instructions(t, a).values()
                if i.mnemonic == "call" or "rip" in i.op_str]
    assert operands == [x for x, *_ in fields]
    placed = bytearray(body)
    helpers = {}
    for row, (x, kind, sym, add) in zip(masks, fields):
        label = sym.name or obj.sections[sym["st_shndx"]].name.removeprefix(".text.")
        if kind == 2:
            dst = {41: diag, 48: vtable, 517: location, 530: location}[x]
            row.update(check_data(t, obj, sym, defs, funcs, x, dst))
        else:
            if kind == 9:
                (dst, callee), = [v for key, v in GOT.items() if key in label]
                assert t.rel[dst] == callee
                row["pointee"] = hex(callee)
            else:
                dst, = [v for key, v in direct.items() if key in label]
                callee = dst
            if label in funcs:
                _, code, operands, _, _ = funcs[label]
                actual = t.read(callee, t.fde[callee] - callee)
                ok = visitors.matches(code, actual, writers.masks(operands, code))
                assert ok == (callee not in (tree, drop))
                helpers[hex(callee)] = dict(compiled=len(code), target=len(actual), masked_equal=ok,
                                            compiled_sha256=sha(code), target_sha256=sha(actual))
            else:
                assert label in ("sdallocx", "_Unwind_Resume")
        assert visitors.rel(t, a+x) == dst
        struct.pack_into("<i", placed, x, dst + add - a - x)
        row.update(destination=hex(dst), symbol=label)
    assert placed == target and len(helpers) == 8
    assert not visitors.matches(body[:-1], target, masks)
    for shift in (-1, 1):
        assert not visitors.matches(body, t.read(a+shift, 622), masks)
    for r in masks:
        assert not visitors.matches(body, target, [m for m in masks if m != r])
        wrong = placed.copy()
        wrong[r["offset"]] ^= 1
        assert wrong != target
    mask = {p for x, *_ in fields for p in range(x, x+4)}
    assert len(mask) == 80
    for i in range(622):
        bad = placed.copy()
        bad[i] ^= 1
        assert visitors.matches(body, bad, masks) == (i in mask)
    return dict(start=a, end=a+622, caller=hex(parent), call=hex(call), symbol=name, source_offset=0,
                source_body_sha256=sha(body), target_body_sha256=sha(target), raw=target.hex(),
                raw_equal=sum(x == y for x, y in zip(body, target)), relocations=masks,
                placed_sha256=sha(placed), helpers=helpers, unwind=unwind(t, a, obj, section))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=3, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = state.Target()
    results = []
    for path in args.builds[:2]:
        built = load(path)
        records = [compare(t, built, case) for case in CASES]
        results.append((built[0][1][1], records))
    assert results[0] == results[1]
    body, records = results[0]
    twins = [a for a in t.bylen[622] if visitors.matches(body, t.read(a, 622), records[0]["relocations"])]
    assert twins == [0x1802e30, 0x2f87300, 0x47da140]
    for row in records:
        assert [a for a in twins if t.read(a, 622).hex() == row["raw"]] == [row["start"]]
    control = load(args.builds[2])[0][1][1]
    assert len(control) == 524
    report = dict(target_sha256=state.SHA, records=records, masked_twins=twins, default_import_control=control.hex())
    for file, data in [("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", body)]:
        if args.write:
            (HERE/file).write_bytes(data)
        assert (HERE/file).read_bytes() == data
        print(file, sha(data))
    print("Linux x86-64 node #115", state.SHA)
    for r in records:
        u = r["unwind"]
        print(hex(r["start"]), r["raw_equal"], "raw / 622, 542/542 outside 20 fields, 622 placed,",
              len(bytes.fromhex(u["cfi"])), "CFI,", len(bytes.fromhex(u["table"])), "LSDA bytes")
    print("Two builds agree. Default import control 524 bytes. Shift, truncation, field and bit controls passed.")


if __name__ == "__main__":
    main()
