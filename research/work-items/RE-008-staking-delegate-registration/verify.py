"""RE-008 #3928. Check the linked registration call and both uses of Runtime."""
import argparse
import json
from pathlib import Path
import re
import runpy
import struct
import tempfile

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
P = Path("research/work-items")
PREV = P / "RE-008-staking-delegate-ledger"
old = runpy.run_path(str(PREV / "verify.py"))
state, v, shared, u, objlib, image, sha, function = (
    old[k] for k in ("state", "v", "shared", "u", "objlib", "image", "sha", "function"))
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CALL, LEDGER, REG, SEARCH = 0x2c68bb0, 0x3c34fd0, 0x3c3a0b0, 0x4555050
LENGTH = {CALL: 720, LEDGER: 2622, REG: 469, SEARCH: 509}
SLOTS = {0x64e7e70: LEDGER, 0x64e7e78: REG}
prior = json.loads((PREV / "records.json").read_bytes())
assert prior["target"] == SHA
plans = {int(row["start"], 16): [(f["offset"], f["kind"], f["symbol"], int(f["va"], 16))
                                for f in row["fields"]] for row in prior["rows"]}
plans[REG] = [(0x4d, 9, "memcmp", 0x64dfb50), (0xf6, 4, "binary_search_by", SEARCH),
              (0x155, 4, "4drop7dispose", 0x3d08df0)]


# The shared row changes four Rust symbol suffixes. Keep the identities
# distinct even for search helpers with identical unrelocated bytes.
SUFFIX = {0x3a3: "722067af13d4aa43", 0x3ff: "f0be53078624f348",
          0x5b8: "37c6aef7a19f3733", 0x821: "37c6aef7a19f3733", 0x9b9: "584934b831c89a1a"}


def measure(t, frames, path):
    obj = state.Obj(path)
    elf = objlib.Object(path.read_bytes())
    unwind = {r[0]: r[1:] for r in u.object_frames(elf, set(LENGTH.values()))}
    roots = {CALL: function(obj, "token_delegate"), LEDGER: function(obj, "change_delegation"),
             REG: function(obj, "registration")}
    searches, results = {}, []

    def compare(a, fn, padding):
        name, code, fields, sec, pos = fn
        n = LENGTH[a]
        assert pos == 0 and len(code) == n == t.fde[a]-a
        text, _, cie, cfi, lsda = unwind[name]
        frame = frames.get(a)
        assert text == code and frame["size"] == n and lsda is None
        assert u.compare(frame, frames.read, cie, cfi, lsda) == padding
        placed = bytearray(code)
        ops = shared["instructions"](t, a)
        refs = []
        for (x, kind, sym, add), (off, k, expected, dest) in zip(fields, plans[a], strict=True):
            assert (x, kind, add) == (off, k, -4) and sym["st_value"] == 0
            assert code[x:x+4] == bytes(4)
            index = sym["st_shndx"]
            label = sym.name
            if k == 4:
                child, = [f for f in obj.funcs if f[3] == index and not f[4]]
                label = child[0]
                assert sym.name in ("", label)
                if a == LEDGER and x in SUFFIX:
                    expected = re.sub(r"17h[0-9a-f]{16}E$", "17h"+SUFFIX[x]+"E", expected)
                if a == REG:
                    assert expected in label
                else:
                    assert expected == label
                if dest == SEARCH:
                    assert searches.setdefault(a, child)[3] == index
            elif k == 9:
                assert label == expected
                if dest in SLOTS:
                    target = SLOTS[dest]
                    assert index == roots[target][3] and t.rel[dest] == target, (k, index, expected, sym.name, hex(t.rel[dest]))
                else:
                    assert index == "SHN_UNDEF"
            else:
                assert k == 2 and label == expected and dest == 0x459058
                assert obj.bytes(index)[:8] == t.read(dest, 8) == struct.pack("<d", 31557600.)
            op, = [op for op in ops.values() if v.field(op) == a+x]
            assert v.destination(op) == dest
            struct.pack_into("<i", placed, x, dest+add-a-x)
            refs.append([x, k, label, hex(dest), op.bytes.hex()])
        target = t.read(a, n)
        assert placed == target and code != target
        results.append(dict(start=hex(a), end=hex(a+n), name=name, section=sec,
                            raw=sum(x == y for x, y in zip(code, target)), outside=n-4*len(fields),
                            compiler=sha(code), placed=sha(placed), fields=refs, fde=hex(frame["fde"]),
                            cie=cie.hex(), cfi=cfi.hex(), extra_nops=padding))
        return code

    for a, fn in roots.items():
        compare(a, fn, 0 if a == CALL else 4)
    assert searches[REG][3] != searches[LEDGER][3]
    assert compare(SEARCH, searches[LEDGER], 0) == compare(SEARCH, searches[REG], 4)
    return results, b"".join(fn[1] for fn in roots.values()) + searches[LEDGER][1]


def policy(t, frames, folder, baseline, path=None, selector_padding=0):
    path = path or folder/"policy.o"
    obj = state.Obj(path)
    native = objlib.Object(path.read_bytes())
    unwind = {r[0]: r[1:] for r in u.object_frames(native, {78, 109})}
    def by_section(index):
        fn, = [r for r in obj.funcs if r[3] == index and r[4] == 0]
        return fn

    call = function(obj, "token_delegate")
    assert call[1] == baseline[:720]
    x, kind, sym, add = call[2][3]
    assert (x, kind, sym.name, add) == (0x1f7, 9, "exempt", -4)
    assert t.rel[0x64e7e80] == 0x46f40b0
    assert CALL+x+4+struct.unpack("<i", t.read(CALL+x, 4))[0] == 0x64e7e80
    selector = by_section(sym["st_shndx"])
    assert selector[0] == "exempt"
    wrong = function(state.Obj(folder/"wrong.o"), "exempt")[1]
    assert len(wrong) == 109 and wrong[3] == 2 and selector[1][3] == 3
    assert wrong[:3]+wrong[4:] == selector[1][:3]+selector[1][4:]
    guard = runpy.run_path(str(P/"RE-008-staking-guard-3c377b0/census.py"))
    assert guard["DIGEST"] == SHA
    cell, table, loc = (guard[k] for k in ("CELL", "TABLE", "LOC"))
    shim, closure = guard["SHIM"], guard["CLOSURE"]
    plan = [(8, 2, "", cell), (19, 2, "", cell), (30, 9, "foundation_validators", 0x64e5be8),
            (41, 2, "", cell), (63, 2, "", cell), (70, 2, "", table), (77, 2, "", loc),
            (93, 9, "Once4call", 0x64df9f0), (104, 2, "", cell)]
    refs, data, rows, blob = {}, [], [], bytearray()

    def place(a, fn, spec, n):
        name, body, fields, _, _ = fn
        text, _, cie, cfi, lsda = unwind[name]
        frame = frames.get(a)
        assert text == body and len(body) == n == t.fde[a]-a == frame["size"] and lsda is None
        assert u.compare(frame, frames.read, cie, cfi, lsda) == (selector_padding if a == 0x46f40b0 else 0)
        placed, details = bytearray(body), []
        for (x, k, sym, add), (off, kind, label, base) in zip(fields, spec, strict=True):
            assert (x, k, add) == (off, kind, 20 if a == 0x46f40b0 and x in (8, 63) else -4)
            assert not sym["st_value"] and body[x:x+4] == bytes(4)
            index = sym["st_shndx"]
            if k == 2:
                assert refs.setdefault(base, index) == index and isinstance(index, int)
            else:
                assert index == "SHN_UNDEF" and label in sym.name
                assert t.rel[base] == guard["SLOTS"][base]
            struct.pack_into("<i", placed, x, base+add-a-x)
            details.append([x, k, sym.name, add, hex(base)])
        target = t.read(a, n)
        assert target == placed
        rows.append(dict(start=hex(a), end=hex(a+n), symbol=name, fields=details,
                         raw=sum(x == y for x, y in zip(body, target)), placed=sha(target),
                         compiler=sha(body), fde=hex(frame["fde"]), cie=cie.hex(), cfi=cfi.hex()))
        blob.extend(body)

    place(0x46f40b0, selector, plan, 109)
    for offset, addr in ((24, shim), (32, closure)):
        k, s, d = obj.relocs[refs[table]][offset]
        assert (k, d, s["st_value"]) == (1, 0, 0)
        fn = by_section(s["st_shndx"])
        assert guard["SPECS"][addr][0] in fn[0]
        place(addr, fn, guard["PANIC"], 78)
    for addr, n, offsets in ((cell, 32, [0]), (table, 40, [24, 32]), (loc, 24, [0]), (0x64936e8, 24, [0])):
        idx = refs[addr]
        raw = obj.bytes(idx)
        assert len(raw) == n and raw == t.read(addr, n)
        assert sorted(obj.relocs[idx]) == offsets
        for x in offsets:
            kind, s, d = obj.relocs[idx][x]
            assert kind == 1 and t.rel[addr+x] == guard["SLOTS"][addr+x]
            if addr == cell:
                assert d == s["st_value"] == 0
                init = by_section(s["st_shndx"])
                assert len(init[1]) == 6 and init[2][0][2].name == "initial_exempt"
                assert t.fde[0x46e7ec0]-0x46e7ec0 == 277
            elif addr != table:
                path_bytes = obj.bytes(s["st_shndx"])
                start = s["st_value"] + d
                length = int.from_bytes(raw[8:16], "little")
                assert path_bytes[start:start+length] == guard["FILE"] == t.read(t.rel[addr], length)
        data.append([hex(addr), raw.hex(), [[x, hex(t.rel[addr+x])] for x in offsets]])
    return dict(rows=rows, data=data, initializer=[6, 277], wrong_tag=sha(wrong)), bytes(blob)


def clock(t, frames, folder, baseline, path=None):
    path = path or folder/"clock/linked.o"
    obj = state.Obj(path)
    deadline, duration, time, date = 0x3d66200, 0x15ed960, 0x162a9a0, 0x16290d0
    # Fixed addresses for the staking twin. These are checked against
    # references in this FDE, independently of the observer's own text.
    specs = {
        deadline: ("deadline", 286, 4, [0x64e0f70, 0x64e0f78, 0x64e0aa0, 0x4679d0]),
        duration: ("21duration_from_seconds", 545, 0,
                   [0x4599a0, 0x64e1890, 0x459090, 0x459090, 0x459360, 0x458d58]),
        time: ("22overflowing_add_signed", 354, 4,
               [0x6405848, 0x64df520, 0x6405860, 0x64df520, 0x64058a8, 0x64df848,
                0x6405890, 0x64df848, 0x6405878, 0x64df520, 0x6405830, 0x64df520]),
        date: ("8add_days", 556, 4,
               [0x46bcaa, 0x46be3b, 0x6405408, 0x64df848, 0x64053c0, 0x64df848,
                0x6405420, 0x64df620, 0x64053d8, 0x64df620, 0x64053f0, 0x64df520])}
    slots = {0x64e0f70: duration, 0x64e0f78: time, 0x64e0aa0: date}
    external = {0x64e1890: ("round", 0x63efe40), 0x64df520: ("panic_const_add_overflow", 0x1681da0),
                0x64df848: ("panic_const_sub_overflow", 0x1681e40),
                0x64df620: ("panic_bounds_check", 0x1680cbf)}
    native = objlib.Object(path.read_bytes())
    unwind = {r[0]: r[1:] for r in u.object_frames(native, {s[1] for s in specs.values()})}
    call = function(obj, "token_delegate")
    assert call[1] == baseline[:720]
    assert function(obj, "change_delegation")[1] == baseline[720:3342]
    assert function(obj, "registration")[1] == baseline[3342:3811]
    assert function(obj, "exempt")[1] == baseline[4320:4429]
    for field, symbol, slot, addr in [(302, "change_delegation", 0x64e7e70, LEDGER),
                                      (459, "registration", 0x64e7e78, REG),
                                      (503, "exempt", 0x64e7e80, 0x46f40b0),
                                      (658, "deadline", 0x64e7e88, deadline)]:
        (_, k, ref, add), = [r for r in call[2] if r[0] == field]
        assert (k, ref.name, add, ref["st_value"]) == (9, symbol, -4, 0)
        assert ref["st_shndx"] == function(obj, symbol)[3] and t.rel[slot] == addr
        assert CALL+field+4+struct.unpack("<i", t.read(CALL+field, 4))[0] == slot
    ir, = [l.strip() for l in (folder/"clock/token_low.ll").read_text().splitlines()
           if "call void @deadline(" in l]
    assert "sret([12 x i8])" in ir and ir.count("dereferenceable(12)") == 2
    assert "double noundef 3.155760e+07" in ir
    rows, blob, functions = [], bytearray(), {deadline: function(obj, "deadline")}
    for a, (marker, n, padding, addresses) in specs.items():
        name, code, fields, sec, pos = functions[a]
        text, _, cie, cfi, lsda = unwind[name]
        frame = frames.get(a)
        assert marker in name and pos == 0 and len(code) == n == t.fde[a]-a == frame["size"]
        assert code == text and lsda is None and u.compare(frame, frames.read, cie, cfi, lsda) == padding
        placed, links = bytearray(code), []
        for (x, k, sym, add), dest in zip(fields, addresses, strict=True):
            idx, start = sym["st_shndx"], sym["st_value"]
            assert add == -4 and code[x:x+4] == bytes(4)
            link = dict(offset=x, kind=k, destination=hex(dest), name=sym.name)
            if dest in slots:
                next_va = slots[dest]
                child, = [f for f in obj.funcs if f[3] == idx and f[0] == sym.name]
                assert k == 9 and start == 0 and t.rel[dest] == next_va
                functions[next_va] = child
                link["target"] = hex(next_va)
            elif dest in external:
                part, target = external[dest]
                assert k == 9 and idx == "SHN_UNDEF" and part in sym.name and t.rel[dest] == target, (k, idx, part, sym.name, hex(t.rel[dest]))
                link["target"] = hex(target)
            else:
                assert k == 2
                data = obj.bytes(idx)
                size = 8 if a == duration else len(data)
                assert data[start:start+size] == t.read(dest, size)
                link.update(size=size, digest=sha(t.read(dest, size)))
                if size == 24:
                    (off, (ty, file, d)), = obj.relocs[idx].items()
                    assert (off, ty, start) == (0, 1, 0)
                    count, line, col = struct.unpack_from("<QII", data, 8)
                    p = d + file["st_value"]
                    source = obj.bytes(file["st_shndx"])[p:p+count]
                    assert source == t.read(t.rel[dest], count)
                    link.update(source=source.decode(), line=line, column=col)
                else:
                    assert size in (8, 12, 400, 401) and not obj.relocs.get(idx)
            struct.pack_into("<i", placed, x, dest+add-a-x)
            links.append(link)
        target = t.read(a, n)
        assert placed == target and code != target
        rows.append(dict(start=hex(a), end=hex(a+n), name=name, fields=links,
                         compiler=sha(code), placed=sha(target), fde=hex(frame["fde"]),
                         cie=cie.hex(), cfi=cfi.hex(), extra_nops=padding,
                         raw=sum(x == y for x, y in zip(code, target))))
        blob.extend(code)
    return dict(rows=rows, ir=ir), bytes(blob)


def controls(folder):
    actual, borrow, shifted = (state.Obj(folder / f) for f in ("all.o", "borrow.o", "shifted.o"))
    def body(o, symbol):
        return function(o, symbol)[1]
    call = body(borrow, "token_delegate")
    assert len(call) == 695 and body(borrow, "registration") == body(actual, "registration")
    baseline = body(actual, "registration")
    moved = body(shifted, "registration")
    diff = [i for i, (x, y) in enumerate(zip(baseline, moved, strict=True)) if x != y]
    assert diff == [311, 318] and all(moved[i] == baseline[i]+4 for i in diff)
    assert body(actual, "change_delegation") == body(shifted, "change_delegation")
    return dict(borrowed=[len(call), sha(call)], shifted=[len(moved), sha(moved), diff])


def abi(folder, borrowed=False):
    caller = folder/"temporary" if borrowed else folder
    callee = folder/"borrow" if borrowed else folder
    call, = [l.strip() for l in (caller/"token_low.ll").read_text().splitlines()
             if "call void @registration(" in l]
    definition, = [l for f in callee.glob("reg.*.ll") for l in f.read_text().splitlines()
                   if l.startswith("define dso_local void @registration(")]
    for line in (call, definition):
        assert "sret([112 x i8])" in line and "readonly" in line.split(", ptr ")[1]
        assert re.findall(r"align (\d+)", line) == ["16", "8", "1"]
        assert re.findall(r"dereferenceable\((\d+)\)", line) == ["112", "784", "20"]
    assert ("dead_on_return" in definition) != borrowed
    assert ("readonly" in call.split(", ptr ")[2]) == borrowed
    return [call, definition]


def reject(t, frames, folder):
    path = folder/"all.o"
    data = path.read_bytes()
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        text = elf.get_section_by_name(".text.registration")["sh_offset"]
        rel = elf.get_section_by_name(".rela.text.token_delegate")
        off = rel["sh_offset"] + 48
        assert rel["sh_entsize"] == 24 and struct.unpack_from("<Q", data, off)[0] == 0x1cb
        assert data[off+12:off+16] != data[off-12:off-8]
    changes = [(off+12, data[off-12:off-8])]
    for pos in (off, off+8, off+16, text, text+311, text+318, text+468):
        changes.append((pos, bytes([data[pos] ^ 1])))
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        for pos, value in changes:
            bad = Path(tmp)/"bad.o"
            bad.write_bytes(data[:pos]+value+data[pos+len(value):])
            try:
                measure(t, frames, bad)
            except AssertionError:
                continue
            raise AssertionError(hex(pos))
    return len(changes)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("dirs", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    a, b = args.dirs
    assert a.resolve() != b.resolve() and SHA == state.SHA
    t = state.Target()
    old["link"]["imports"](t)
    frames = u.Frames(image.read_target(image.NODE.read_bytes()))
    for f in ("all.o", "wrong.o", "policy.o", "selector.rs", "borrow.o", "shifted.o", "temporary.o", "caller.rs", "ledger.rs", "registration.rs"):
        assert (a/f).read_bytes() == (b/f).read_bytes()
    assert (a/"caller.rs").read_bytes() == (PREV/"caller.rs").read_bytes()
    assert (a/"registration.rs").read_bytes() == (HERE/"registration.rs").read_bytes()
    rows, blob = measure(t, frames, a/"all.o")
    assert (rows, blob) == measure(t, frames, b/"all.o")
    assert controls(a) == controls(b) and abi(a) == abi(b)
    temporary, other = measure(t, frames, a/"temporary.o")
    assert other == blob and temporary == rows
    assert abi(a, True) == abi(b, True)
    assert (a/"selector.rs").read_bytes() == (HERE/"selector.rs").read_bytes()
    selector, extra = policy(t, frames, a, blob)
    assert (selector, extra) == policy(t, frames, b, blob)
    blob += extra
    assert (a/"clock/linked.o").read_bytes() == (b/"clock/linked.o").read_bytes()
    deadline, clocks = clock(t, frames, a, blob)
    assert (deadline, clocks) == clock(t, frames, b, blob)
    blob += clocks
    result = dict(target=SHA, deadline=deadline, selector=selector, temporary_abi=abi(a, True), joined=sha((a/"all.o").read_bytes()), rows=rows,
                  abi=abi(a), controls=controls(a), rejected=reject(t, frames, a))
    print(SHA, "two builds agree")
    for row in rows:
        print(row["start"], row["end"], "raw", row["raw"], "outside", row["outside"],
              "fields", len(row["fields"]), "extra_nops", row["extra_nops"], row["placed"])
    for row in selector["rows"] + deadline["rows"]:
        print(row["start"], row["end"], "raw", row["raw"], "fields", len(row["fields"]), row["placed"])
    print("Borrow of temporary agrees on all four extents, fields and unwind checks")
    print("controls", result["controls"], "mutations rejected", result["rejected"])
    for name, data in (("bodies.bin", blob), ("records.json", (json.dumps(result, indent=2, sort_keys=True)+"\n").encode())):
        if args.write:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data
        print(name, len(data), sha(data))
