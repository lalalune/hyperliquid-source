"""RE-005. Bind the two TWAP constructors to data, cleanup functions and unwind records."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import runpy
import struct
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
BASE = runpy.run_path(str(ITEMS / "RE-010-node115-error-drop-copies/verify.py"))
U, D, OBJ = BASE["u"], BASE["d"], BASE["last"]
frames = U.Frames(D.read_target(D.NODE.read_bytes()))
relative = frames.image.relative()
read = frames.read
# Constructor, vtables, location, methods (drop, str, char, fmt, Debug), reserve, literal.
CASES = {
    0x2e325b0: ((59, 146, 153), (0x64512e0, 0x6451a00, 0x6451310),
                (0x2df70d0, 0x2cefa50, 0x2cef940, 0x2dd34d0, 0x2cef920), 0x231e050, 0x6166cc),
    0x30461f0: ((62, 141, 148), (0x6464e90, 0x6464ed8, 0x6464ec0),
                (0x3025e60, 0x2f342d0, 0x2f341c0, 0x44dcd70, 0x2f341a0), 0x43bd910, 0x7930df),
}
DROPS = {
    "drops": {488: 0x2df6730, 388: 0x2dfd080, 209: 0x2df7230, 226: 0x2dffc10},
    "rmp": {842: 0x3025070, 209: 0x3025e80, 226: 0x302ef40},
}
TABLES = {0x615708: 156, 0x615978: 26, 0x6159e0: 7, 0x615d94: 36,
          0x6590f0: 156, 0x659360: 26, 0x6593c8: 36, 0x659458: 7}
TYPES = {488: "model..Error", 842: "model..Error", 388: "model..Inner",
         209: "std..io..error..Error", 226: "model..tm..T"}
METHODS = ("drop_in_place$LT$alloc..string..String", "5Write9write_str",
           "5Write10write_char", "5Write9write_fmt", "5ErrorNtB5_5Debug3fmt")


def objects(folder):
    for path in sorted(folder.glob("*.node115_error_drop.*.o")):
        yield OBJ.Object(path.read_bytes())


def digest(x):
    return hashlib.sha256(x).hexdigest()


def target(a, p):
    return a + p + 4 + struct.unpack("<i", read(a+p, 4))[0]


def flip(data, p):
    return data[:p] + bytes([data[p] ^ 1]) + data[p+1:]


def compare(o, a, symbol):
    native = frames.get(a)
    n = native["size"]
    (_, b, mask, cie, code, lsda), = [x for x in U.object_frames(o, {n}) if x[0] == symbol]
    section, = [o.sections[i]["name"] for s, i, _, _ in o.functions if s == symbol]
    fields = list(o.relocations(section))
    assert all(k in (2, 4, 9) and b[p:p+4] == bytes(4) for p, k, _, _ in fields)
    assert sum(mask) == len(fields)*4
    raw = read(a, n)
    fixed = [i for i in range(n) if not mask[i]]

    def matches(x):
        return len(x) == n and all(x[i] == raw[i] for i in fixed)

    assert matches(b) and not matches(b[:-1])
    assert not any(matches(flip(b, i)) for i in (fixed[0], fixed[-1]))
    assert U.compare(native, read, cie, code, lsda) == 0
    if lsda:
        actual = read(native["lsda"], len(lsda))
        assert all(flip(lsda, i) != actual for i in (0, -1 + len(lsda)))
    assert a not in rows
    rows[a] = dict(symbol=symbol, source=b.hex(), target=digest(raw), raw=sum(x == y for x, y in zip(raw, b)),
                   fixed=len(fixed), fde=hex(native["fde"]), cie=cie.hex(), cfi=code.hex(),
                   lsda_va=hex(native["lsda"] or 0), lsda=(lsda or b"").hex(),
                   fields=[[p, k, s, add, hex(target(a, p))] for p, k, s, add in fields])
    print(hex(a), n, "raw", rows[a]["raw"], "fixed", len(fixed), "LSDA", len(lsda or b""))
    return section, fields


def data_record(o, sec, va, links):
    # Static RELA writes zero-filled fields. Node .rela.dyn supplies relative addresses.
    b = o.data[sec]
    assert read(va, len(b)) == b
    rels = list(o.relocations(sec))
    assert [p for p, *_ in rels] == list(links)
    actual = {p: relative[va+p] for p in range(len(b)) if va+p in relative}
    assert actual == links
    assert all((k, add) == (1, 0) and b[p:p+8] == bytes(8) for p, k, _, add in rels)
    assert all((links | {p: v ^ 1}) != actual for p, v in links.items())
    data[hex(va)] = dict(source=b.hex(), fields=[[p, s, hex(links[p])] for p, _, s, _ in rels])
    return [s.removeprefix(".text.") for _, _, s, _ in rels]


def constructors(folder):
    units = list(objects(folder))
    for a, (offsets, addresses, methods, reserve, diagnostic) in CASES.items():
        key = "serde_json" if a == 0x2e325b0 else "rmp_serde"
        ((o, sym),) = [(o, s) for o in units for s, *_ in o.functions
                  if key in s and "serde_core..de..Error$GT$6custom" in s]
        _, fields = compare(o, a, sym)
        refs = [(p, sec) for p, k, sec, add in fields if k == 2 and sec.startswith(".data.rel.ro") and add == -4]
        assert tuple(p for p, _ in refs) == offsets
        assert tuple(target(a, p) for p in offsets) == addresses
        w, e, loc = [sec for _, sec in refs]
        assert o.data[w] == struct.pack("<6Q", 0, 24, 8, 0, 0, 0)
        assert o.data[e] == struct.pack("<4Q", 0, 0, 1, 0)
        assert o.data[loc] == struct.pack("<QQII", 0, 75, 2916, 14)
        names = data_record(o, w, addresses[0], dict(zip((0, 24, 32, 40), methods[:4])))
        names += data_record(o, e, addresses[1], {24: methods[4]})
        path, = data_record(o, loc, addresses[2], {0: 0x4313e9})
        filename = o.data[path]
        assert len(filename) == 76 and filename[-1] == 0 and filename.endswith(b"/library/alloc/src/string.rs\0")
        assert read(0x4313e9, 76) == filename
        for i, (addr, name, pattern) in enumerate(zip(methods, names, METHODS, strict=True)):
            assert pattern in name
            if addr == 0x44dcd70:  # external edge, outside the lane
                continue
            owner = o
            if i == 3:
                owner, = [unit for unit in units if any(s == name for s, *_ in unit.functions)]
            _, edges = compare(owner, addr, name)
            expected = [[(16, 9, "_rjem_sdallocx", 0x64df4a0)],
                        [(46, 9, "memcpy", 0x64df508), (95, 4, "do_reserve_and_handle", reserve)],
                        [(113, 4, "do_reserve_and_handle", reserve)],
                        [(9, 2, ".data.rel.ro", addresses[0]), (15, 9, "4core3fmt5write", 0x64df6f0)],
                        [(14, 2, ".rodata", diagnostic)]][i]
            for (p, k, label, add), (off, kind, fragment, dst) in zip(edges, expected, strict=True):
                assert (p, k, add, target(addr, p)) == (off, kind, -4, dst) and fragment in label
            if i == 3:
                nested = edges[0][2]
                assert owner.data[nested] == o.data[w]
                assert list(owner.relocations(nested)) == list(o.relocations(w))
            if i == 4:
                assert o.data[edges[0][2]] == read(diagnostic, 5) == b"Error"
        outer = 0x2df6730 if key == "serde_json" else 0x3025070
        assert [target(a, p) for p, k, s, _ in fields if k == 4 and "drop_in_place" in s] == [outer]*2
        print(hex(a), "data", *map(hex, addresses), filename[:-1].decode(), 2916, 14)


def cleanup(folder, cases):
    found = {}
    for o in objects(folder):
        for s, _, _, n in o.functions:
            if n in cases and "drop_in_place$LT$" + TYPES[n] + "$GT$" in s:
                assert cases[n] not in found
                found[cases[n]] = o, s
    assert set(found) == set(cases.values())
    for a, (o, sym) in found.items():
        sec, fields = compare(o, a, sym)
        starts = sorted(add+4 for _, k, _, add in fields if k == 2)
        for p, k, label, add in fields:
            dst = target(a, p)
            if k == 2:
                first = add+4
                end = next((x for x in starts if x > first), None)
                labels = BASE["table"](o, sec, label, first, end)
                n = TABLES[dst]
                assert dst not in tables and len(labels) == n
                assert all(0 <= x < frames.get(a)["size"] for x in labels)
                want = [a + x - dst for x in labels]
                raw = read(dst, 4*n)
                assert list(struct.unpack(f"<{n}i", raw)) == want
                for j in (0, n-1):
                    assert list(struct.unpack(f"<{n}i", flip(raw, j*4))) != want
                tables[dst] = labels
            elif dst in found:
                assert k == 4 and add == -4 and label.removeprefix(".text.") == found[dst][1]
            else:
                assert add == -4 and (k, label, dst) in (
                    (9, "_rjem_sdallocx", 0x64df4a0), (4, "_Unwind_Resume", 0x63f0a50))


def control(folder):
    # Compare the original constructor CGUs with the address-taken I/O build.
    a = 0x3025070
    b = bytes.fromhex(rows[a]["source"])
    count = 0
    for o in objects(folder):
        for sym, i, _, n in o.functions:
            if "drop_in_place$LT$model..Error$GT$" not in sym:
                continue
            assert n == len(b)
            x = o.data[o.sections[i]["name"]]
            assert [j for j in range(n) if b[j] != x[j]] == [300, 301, 381, 382, 449]
            assert any("drop_in_place$LT$std..io..error..Error" in s and size == 206
                       for s, _, _, size in o.functions)
            count += 1
    assert count == 2
    for pos in (299, 380, 448):
        print("0x3025070", pos, "control", x[pos:pos+5].hex(), "address", b[pos:pos+5].hex())


def slots():
    elf = ELFFile(io.BytesIO(frames.image.blob))
    assert relative[0x64df4a0] == 0x635de30 and relative[0x64df6f0] == 0x1680500
    assert read(0x63f0a50, 2) == b"\xff\x25" and target(0x63f0a50, 2) == 0x64ee178
    for section, slot, kind, name in ((".rela.dyn", 0x64df508, 6, "memcpy"),
                                       (".rela.plt", 0x64ee178, 7, "_Unwind_Resume")):
        rel = elf.get_section_by_name(section)
        r, = [x for x in rel.iter_relocations() if x["r_offset"] == slot]
        assert r["r_info_type"] == kind and r["r_addend"] == 0
        assert elf.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"]).name == name


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    rows, data, tables = {}, {}, {}
    print(D.SHA)
    slots()
    constructors(args.objects / "staticlib")
    for folder, cases in DROPS.items():
        cleanup(args.objects / folder, cases)
    control(args.objects / "staticlib")
    assert len(rows) == 18 and len(data) == 6 and tables.keys() == TABLES.keys()
    for a, r in rows.items():
        if a in CASES or a in DROPS["drops"].values():
            packet = "custom" if a in CASES else "json-drop"
            blob = (ITEMS / ("RE-005-i3912-twap-" + packet) / "bodies.bin").read_bytes()
            assert blob.count(bytes.fromhex(r["source"])) == 1
    totals = dict(functions=len(rows), raw=sum(r["raw"] for r in rows.values()),
                  fixed=sum(r["fixed"] for r in rows.values()),
                  extent=sum(len(r["source"])//2 for r in rows.values()),
                  lsda=sum(len(r["lsda"])//2 for r in rows.values()),
                  entries=sum(map(len, tables.values())), records=len(data),
                  pointers=sum(len(r["fields"]) for r in data.values()))
    print(totals)
    doc = dict(target=D.SHA, totals=totals, data=data, functions={hex(a): r for a, r in rows.items()},
               tables={hex(a): t for a, t in tables.items()})
    path = HERE / "comparison.json"
    if args.write:
        path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    assert json.loads(path.read_text(encoding="utf-8")) == doc
    print("comparison reproduced")
