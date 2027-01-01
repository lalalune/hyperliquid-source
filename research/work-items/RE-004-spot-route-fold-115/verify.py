"""Static link and cleanup checks for the #115 spot conversion iterator."""
import json
from hashlib import sha256
from pathlib import Path
import runpy
import struct
import sys

import capstone

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
h = runpy.run_path("research/work-items/RE-004-spot-product-115/verify.py")
u, d, objlib, compare = (h[k] for k in ("u", "d", "objlib", "compare"))
FOLD, COLLECT, SLICE, SHUNT = 0x58688C0, 0x5962040, 0x5948190, 0x5953A30
FREE = (9, "_rjem_sdallocx", 0x64DF4A0)
RESUME = (4, "_Unwind_Resume", 0x63F0A50)
# Size, raw agreements, symbol discriminator, field offset/type/name/destination.
SPECS = {
    FOLD: (525, 513, "8try_fold", [
        (79, 9, "memcpy", 0x64DF508), (261, 9, "route", 0x64E6428),
        (513, 4, "slice", SLICE), (521, *RESUME)]),
    COLLECT: (262, 240, "18from_iter_in_place", [
        (78, 4, "fold", FOLD), (159, 4, "slice", SLICE), (194, 4, "slice", SLICE),
        (221, *FREE), (250, 4, "shunt", SHUNT), (258, *RESUME)]),
    SLICE: (190, 187, "drop_in_place$LT$$u5b$rows..Both$u5d$$GT$", [(30, *FREE)]),
    SHUNT: (68, 61, "drop_in_place$LT$core..iter..adapters..GenericShunt",
            [(34, 4, "slice", SLICE), (62, *FREE)]),
}
MATCHES = {FOLD: [0x27058E0, FOLD], COLLECT: [COLLECT],
           SLICE: [SLICE], SHUNT: [0x2826700, SHUNT, 0x59CF3F0]}


def extract(directory):
    found = {}
    for path in sorted(directory.glob("rows.*.o")):
        obj = objlib.Object(path.read_bytes())
        for sym, body, mask, cie, cfi, lsda in u.object_frames(obj, {s[0] for s in SPECS.values()}):
            for va, (n, _, tag, fields) in SPECS.items():
                if len(body) != n or tag not in sym:
                    continue
                assert va not in found
                rels = []
                for r, field in zip(objlib.relocations(obj, ".text." + sym), fields, strict=True):
                    p, k, name, _, _, add = r
                    assert (p, k, add) == (*field[:2], -4)
                    assert body[p:p+4] == bytes(4)
                    rels.append(dict(offset=p, width=4, kind=k, symbol=name, addend=add))
                found[va] = (sym, body, mask, cie, cfi, lsda, rels, path.name)
    assert found.keys() == SPECS.keys()
    assert len({v[-1] for v in found.values()}) == 1
    for va, row in found.items():
        for r, (_, _, name, dest) in zip(row[6], SPECS[va][3], strict=True):
            assert r["symbol"] == (found[dest][0] if dest in found else name)
    return found


def context(f):
    # Reuse the product packet's memcpy import and three call checks in the route.
    h["context"](f)
    rel = f.image.relative()
    assert rel[0x64E6428] == 0x3D19AA0
    assert rel[0x64E4EE8] == 0x3C06980
    assert rel[0x6476678] == 0x432b6f
    assert f.read(0x432b6f, 19) == b"l1/src/spot_meta.rs"
    assert f.read(0x6476680, 16) == struct.pack("<QII", 19, 590, 25)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    records = {}
    for (start, length), checks in {
        (0x50f9a90, 291): {0x50f9ad3: "call 0x5962040"},
        (0x50fb4e0, 291): {0x50fb523: "call 0x5962040"},
        (0x5962040, 262): {
            0x5962092: "mov r13, qword ptr [rsp + 0x30]",
            0x59620bf: "mov qword ptr [r14 + 0x10], 0",
            0x59620e3: "mov qword ptr [rbx], r12",
            0x59620e6: "mov qword ptr [rbx + 8], r15",
            0x59620ea: "mov qword ptr [rbx + 0x10], r13",
            0x5962087: "mov rdx, r15", 0x596208a: "mov rcx, r15",
            0x596208d: "call 0x58688c0", 0x59620de: "call 0x5948190",
            0x5962101: "call 0x5948190", 0x5962139: "call 0x5953a30"},
        (0x3d19aa0, 1477): {
            0x3d19ab7: "mov r15, qword ptr [rdx + 0x250]",
            0x3d19acb: "mov rbp, qword ptr [rdx + 0x258]",
            0x3d19ad2: "test rbp, rbp", 0x3d19ad5: "je 0x3d19b90",
            0x3d19ae4: "cmp r15, rax", 0x3d19ae7: "jae 0x3d1a01e",
            0x3d19b90: "mov byte ptr [r14 + 8], 9",
            0x3d19b95: "mov qword ptr [r14], 3", 0x3d19e28: "mov qword ptr [r14], 2",
            0x3d19d23: "call qword ptr [rip + 0x27cb1bf]",
            0x3d19d29: "mov rbp, qword ptr [rsp + 0xb0]",
            0x3d19d31: "test rbp, rbp", 0x3d19d34: "je 0x3d19ee7",
            0x3d19ee7: "movzx eax, byte ptr [rsp + 0xa8]",
            0x3d19eef: "mov byte ptr [r14 + 8], al", 0x3d19ef3: "jmp 0x3d19b95",
            0x3d1a021: "lea rdx, [rip + 0x275c650]"},
        (0x3c06980, 454): {
            0x3c06abb: "cmp qword ptr [rax + rcx + 0x60], 1",
            0x3c06ac1: "jne 0x3c06af0",
            0x3c06ac6: "cmp r14, 0x5f5e100", 0x3c06acd: "jbe 0x3c06af5",
            0x3c06acf: "mov byte ptr [rbx], 8", 0x3c06ad2: "jmp 0x3c06ad8",
            0x3c06ad8: "xor eax, eax", 0x3c06ada: "mov qword ptr [rbx + 8], rax",
            0x3c06af0: "mov byte ptr [rbx], 0", 0x3c06af3: "jmp 0x3c06ad8",
            0x3c06af5: "jne 0x3c06afc", 0x3c06af7: "mov byte ptr [rbx], 9",
            0x3c06afa: "jmp 0x3c06ad8", 0x3c06b08: "sub rax, r14"},
        (0x5948190, 190): {
            0x59481c0: "add r14, 0x288", 0x59481e8: "cmp dword ptr [r14 - 0x1b8], 2",
            0x5948223: "cmp dword ptr [r14 - 0x90], 2"},
        (0x449bbc0, 385): {
            0x449bcfe: "mov qword ptr [rbx + 0x250], r12",
            0x449bd05: "mov qword ptr [rbx + 0x258], r13"},
    }.items():
        assert f.get(start)["size"] == length
        data = f.read(start, length)
        ins = {pc: (n, op+" "+arg) for pc, n, op, arg in md.disasm_lite(data, start)}
        result = {}
        for pc, wanted in checks.items():
            n, actual = ins[pc]
            assert actual == wanted, (hex(pc), actual)
            result[hex(pc)] = [actual, f.read(pc, n).hex()]
        records[hex(start)] = dict(size=length, sha256=sha256(data).hexdigest(), instructions=result)
    return records


def placed(va, body, shift=None):
    data = bytearray(body)
    for p, _, _, dest in SPECS[va][3]:
        struct.pack_into("<i", data, p, dest + int(p == shift) - va - p - 4)
    return bytes(data)


def measure(directory):
    objs = extract(directory / "first")
    assert objs == extract(directory / "second")
    controls = []
    for path in sorted((directory / "negative").glob("rows.*.o")):
        obj = objlib.Object(path.read_bytes())
        for sym, body, *_ in u.object_frames(obj, {332, 636}):
            if "18from_iter_in_place" in sym or ("8try_fold" in sym and "IntoIter" in sym):
                controls.append((len(body), sym, sha256(body).hexdigest()))
    assert sorted(n for n, _, _ in controls) == [332, 636]
    for n, sym, digest in sorted(controls):
        print("Standalone extent mismatch", sym, n, digest)
    f = u.Frames(d.read_target(d.NODE.read_bytes()))
    assert sha256(f.image.blob).hexdigest() == d.SHA
    flow = context(f)
    sys.path.insert(0, "research/work-items/RE-004-position-ratio-115")
    from compare import c
    extents = c.fde_extents(f.image.blob)[1]
    records, blob = [], b""
    for va, (n, raw, _, fields) in SPECS.items():
        sym, body, mask, cie, cfi, lsda, rels, unit = objs[va]
        native = f.get(va)
        assert native["size"] == n and bool(native["lsda"]) == (va in (FOLD, COLLECT))
        pad = u.compare(native, f.read, cie, cfi, lsda)
        assert pad == 0
        target = f.read(va, n)
        result = compare(body, target, rels)
        assert result["relocation_qualified"] and result["raw_equal_bytes"] == raw
        assert sum(mask) == 4 * len(fields) and placed(va, body) == target
        assert all(placed(va, body, p) != target for p, *_ in fields)
        for i in range(n):
            corrupt = bytearray(target)
            corrupt[i] ^= 1
            assert compare(body, bytes(corrupt), rels)["relocation_qualified"] == bool(mask[i])
            assert placed(va, body) != corrupt
        candidates = [r["start"] for r in extents if r["section"] == ".text" and r["end"] - r["start"] == n]
        matches = [pc for pc in candidates if all(m or x == y for m, x, y in
                   zip(mask, body, f.read(pc, n), strict=True))]
        assert matches == MATCHES[va], matches
        other_edges = {hex(pc): [pc+p+4+struct.unpack("<i", f.read(pc+p, 4))[0] for p, *_ in fields]
                       for pc in matches if pc != va}
        if va == FOLD:
            assert other_edges["0x27058e0"] == [0x64df508, 0x64e6428, 0x2776f90, 0x63f0a50]
            assert f.get(0x2776f90)["size"] == 252
        if va == SHUNT:
            assert other_edges == {"0x2826700": [0x2776f90, FREE[2]], "0x59cf3f0": [SLICE, FREE[2]]}
        print(unit, sym, hex(va), "raw", raw, "/", n, "outside RELA", n-sum(mask), "placed", n)
        print(len(candidates), "equal-size text FDEs, masked matches", *map(hex, matches),
              "CFI padding", pad, "LSDA", lsda and lsda.hex())
        print(n, "byte mutations and", len(fields), "wrong destinations rejected")
        records.append(dict(start=va, end=va+n, fde=native["fde"], symbol=sym, target_hex=target.hex(),
                            source_offset=len(blob), source_body_sha256=sha256(body).hexdigest(),
                            target_body_sha256=sha256(target).hexdigest(), relocations=rels, bindings=fields,
                            comparison=result, cie=cie.hex(), source_cfi=cfi.hex(), target_cfi=native["code"].hex(),
                            lsda_va=native["lsda"], lsda=lsda and lsda.hex(), same_size=len(candidates),
                            matches=matches, excluded_twin_destinations=other_edges))
        blob += body
    return blob, dict(target_sha256=d.SHA, records=records, flow=flow)


if __name__ == "__main__":
    print("RE-004 #3908 node #115", d.SHA)
    blob, doc = measure(Path(sys.argv[1]))
    for name, data in (("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if sys.argv[2:] == ["--write"]:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data
        print(name, sha256(data).hexdigest())
