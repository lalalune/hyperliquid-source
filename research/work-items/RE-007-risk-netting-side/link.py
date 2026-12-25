"""Follow both promoted conversion vtables from the connected #115 side."""
from contextlib import redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

import convert
import joined
import reader
from joined import A, INNER, IO, OUT, P, RUST, decode, elf, need, uw

LIB = ["rustc", "+1.95.0", "--crate-type=rlib", "-Cembed-bitcode=yes", "-O",
       "--edition=2021", "-Coverflow-checks=yes", "-Ccodegen-units=2"]
SIDE = RUST + ["-Cllvm-args=-import-instr-limit=180"]


def build(root, deps, name="convert", *, source=reader.source, vt_fields=(0x5bf, 0xd88)):
    src = source(root)
    lib = root / "convert.rs"
    lib.write_text((P / "convert.rs").read_text().replace("mod qty", "pub mod qty"))
    src.write_text(src.read_text()
                   .replace("i64::try_from(sum.margin).unwrap()", "convert::convert(sum.margin)")
                   .replace("i64::try_from(*c.qty).unwrap()", "convert::qty::qty(*c.qty)"))
    subprocess.run(LIB + [f"--remap-path-prefix={root}=netting", "--crate-name", name,
                          lib, "--out-dir", root], check=True)
    rlib = root / ("lib" + name + ".rlib")
    subprocess.run(SIDE + deps + ["--extern", "convert=" + str(rlib), src, "--out-dir", root], check=True)
    archive = root / "libside.a"
    return inspect_archive(archive, name, vt_fields)


def inspect_archive(archive, name, vt_fields):
    rows, lazy = reader.bind_archive(archive)
    units = {}
    for member in subprocess.check_output(["ar", "t", archive], text=True).splitlines():
        if not member.startswith(("side." + name + ".", "side.core-")):
            continue
        data = subprocess.check_output(["ar", "p", archive, member])
        funcs = elf.functions(data)
        label, = ["core"] if member.startswith("side.core-") else [k for k in ("convert", "qty") if k in funcs]
        need(label not in units, "duplicate codegen unit")
        units[label] = data, ELFFile(BytesIO(data)), funcs
    method_data = rows[joined.MOVE][-1]
    math = ELFFile(BytesIO(method_data))
    vt, = {r["symbol"] for r in rows[joined.MOVE][2] if r["offset"] in vt_fields}
    (_, method), = convert.pointers(math, math.get_section_by_name(vt))
    helper = elf.functions(method_data)[method][1][2]["symbol"]
    for member in subprocess.check_output(["ar", "t", archive], text=True).splitlines():
        if member.startswith("side.side."):
            data = subprocess.check_output(["ar", "p", archive, member])
            funcs = elf.functions(data)
            if helper in funcs:
                need("local" not in units, "ambiguous unit formatter")
                units["local"] = data, ELFFile(BytesIO(data)), funcs
    return rows, lazy, units


def promoted(obj, name):
    sym, = obj.get_section_by_name(".symtab").get_symbol_by_name(name)
    need(sym["st_info"]["bind"] == "STB_GLOBAL" and sym["st_other"]["visibility"] == "STV_HIDDEN",
         "promoted constant")
    section = obj.get_section(sym["st_shndx"])
    need(sym["st_value"] == 0 and sym["st_size"] == section.data_size, "whole section")
    return section


def trace(t, rows, units, dyn):
    _, body, refs, _, unit = rows[A]
    table = ELFFile(BytesIO(unit)).get_section_by_name(".symtab")
    ins = decode(body)
    target = decode(t.read(A, t.fde_extent(A)))
    symbols, aliases = {}, {}
    for va, site in convert.SITES.items():
        label, branch, pc, msg, vt, loc, line = site
        _, obj, funcs = units[label]
        begin = ins[branch].operands[0].imm
        need(ins[branch].mnemonic == "js" and ins[begin+26].op_str == "esi, 0x2b", "conversion")
        fields = [r for r in refs if begin <= r["offset"] < begin+37]
        need(fields == [dict(r, offset=r["offset"]+begin-10) for r in funcs[label][1]], "inlined operands")
        need([r["offset"]-begin for r in fields] == [3, 10, 17, 33], "panic fields")
        need([r["kind"] for r in fields] == [2, 2, 2, 9] and
             all((r["addend"], r["width"]) == (-4, 4) for r in fields), "relocations")
        need("unwrap_failed" in fields[-1]["symbol"], "panic")
        for r, dest in zip(fields[:3], (msg, vt, loc), strict=True):
            symbol = r["symbol"]
            ref, = table.get_symbol_by_name(symbol)
            need(ref["st_shndx"] == "SHN_UNDEF", "cross-unit reference")
            aliases[dest] = symbol
            print(label, "caller field", r["offset"], hex(dest), symbol)
        message, vtable, location = [promoted(obj, aliases[d]) for d in (msg, vt, loc)]
        (at, method), = convert.pointers(obj, vtable)
        need(at == 24 and "TryFromIntError" in method and "Debug3fmt.llvm." in method, "method")
        need(method in funcs, "selected definition")
        (at, file), = convert.pointers(obj, location)
        path = promoted(obj, file).data()
        size, row, col = struct.unpack_from("<QII", location.data(), 8)
        need(at == 0 and len(path) == size+1 and path[size:] == bytes(1) and path[:size].endswith(b".rs"), "source location")
        print(label, "object", body[begin:begin+37].hex(), "target", t.read(A+pc, 37).hex())
        print(label, "Location", row, col, "target", line, 1)
        print(label, "ABS64", method, "size", len(funcs[method][0]))
        local = method, vtable.data(), message.data(), location.data()[16:], funcs[label][0]
        symbols[va] = convert.bind(t, units[label], va, dyn, target, local)
    m, q = symbols.values()
    need(m != q and m.split(".llvm.")[0] == q.split(".llvm.")[0], "distinct promoted methods")
    return symbols, aliases


# Two occurrences in the transition use one more table. The unpromoted
# reference to Debug for &() names another definition in this archive.
METHOD, VT, MESSAGE = 0x43cce10, 0x648c598, 0x7d3212


def transition(t, node, rows, units, dyn, previous):
    _, code, refs, _, data = rows[joined.MOVE]
    obj = ELFFile(BytesIO(data))
    funcs = elf.functions(data)
    table = None
    for off, va, loc, expected in [(0x5b5, 0x448c152, 0x648ba38, 847), (0xd7e, 0x448c900, 0x648b9f0, 848)]:
        fields = [r for r in refs if off <= r["offset"] < off+37]
        raw = t.read(va, 37)
        placed = bytearray(code[off:off+37])
        for r, pos, dest in zip(fields, [3, 10, 17, 33], [MESSAGE, VT, loc, convert.PANIC], strict=True):
            need((r["offset"], r["kind"], r["width"], r["addend"]) ==
                 (off+pos, 9 if pos == 33 else 2, 4, -4), "transition RELA")
            need(va+pos+4+struct.unpack_from("<i", raw, pos)[0] == dest, "transition binding")
            need(placed[pos:pos+4] == bytes(4), "unplaced field")
            struct.pack_into("<i", placed, pos, dest-va-pos-4)
        need(placed == raw, "panic block")
        need("result13unwrap_failed" in fields[3]["symbol"], "transition panic")
        msg, vt, site = [obj.get_section_by_name(r["symbol"]) for r in fields[:3]]
        need(msg.data() == elf.rodata(t, MESSAGE, 43), "transition message")
        need(vt.data() == elf.rodata(t, VT, 32) == struct.pack("<4Q", 0, 0, 1, 0), "transition vtable")
        need(table in (None, vt.name), "both panic sites share the table")
        table = vt.name
        line, col = struct.unpack_from("<II", site.data(), 16)
        size, row, column = struct.unpack("<QII", elf.rodata(t, loc+8, 16))
        path = elf.rodata(t, dyn[loc], size)
        need(path.endswith(b"l1/src/qtys/mod.rs") and (row, column) == (expected, 1), "target Location")
        filename = path.split(b"/")[-1]
        print("transition", hex(off), code[off:off+37].hex(), hex(va), raw.hex())
        print("Location", line, col, "target", filename.decode(), row, column)
    (at, name), = convert.pointers(obj, vt)
    need(at == 24 and "TryFromIntError" in name and "Debug3fmt" in name, "transition method")
    need([i for i in range(32) if VT+i in dyn] == [24] and dyn[VT+24] == METHOD, "target method")
    print("table", hex(VT), vt.data().hex(), "ABS64 +24", name, "RELATIVE", hex(METHOD))
    helper = funcs[name][1][2]["symbol"]
    need(helper != previous[1][1][2]["symbol"], "distinct helper symbols")
    print("unit references", previous[1][1][2]["symbol"], helper)
    only = dict(units, transition=(data, obj, funcs))
    edges = {METHOD: [0x7d0528, *convert.EDGES[convert.QUANTITY][1:]], convert.UNIT: convert.EDGES[convert.UNIT]}
    labels = {METHOD: "transition", convert.UNIT: "local"}
    extra = convert.check_methods(t, node, only, dyn, {METHOD: name}, edges, labels)
    need(extra[0][0] == previous[1][0] and extra[1][0] == previous[2][0], "same unplaced bytes")
    need(t.read(METHOD, 293) != t.read(convert.QUANTITY, 293), "different placed formatters")
    print("two unit definitions placed at one target, no duplicate credit")
    return extra


def verify(t, node, dyn, result, alt):
    rows, lazy, units = result
    symbols, aliases = trace(t, rows, units, dyn)
    evidence = StringIO()
    with redirect_stdout(evidence):
        joined.caller(t, rows, aliases)
        reader.verify(t, node, rows, lazy)
        joined.lookup(t, node, rows, alt)
        joined.compare(t, node, rows[A][-1], {a: rows[a][:3] for a in (OUT, IO, INNER)})
    old = (P / "reader.log").read_text()
    need(evidence.getvalue() == old[old.index("caller field"):old.index("joint 13")], "reader replay")
    print("reader.log caller through last drop identical", elf.sha(evidence.getvalue().encode()))
    methods = convert.check_methods(t, node, units, dyn, symbols)
    return methods, transition(t, node, rows, units, dyn, methods)


def main():
    t, node = elf.Target(), uw.load_target()
    sec = t.secs[".rela.dyn"]
    dyn = {o: v for o, k, v in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    print("RE-007 #3916 node #115", elf.TARGET_SHA256)
    for slot, dest in [(convert.WRITE, 0x1686bd0), (convert.PAD, 0x167fa70), (convert.PANIC, 0x1680c30)]:
        need(dyn[slot] == dest, "dynamic slot")
        print("RELATIVE", hex(slot), hex(dest))
    print(*LIB, "--remap-path-prefix=<build-dir>=netting --crate-name convert (control amounts)")
    print(*SIDE)
    deps = joined.dependencies()
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        alt, _ = reader.build(root / "alt", joined.dependencies(True))
        one = build(root / "one", deps)
        records = verify(t, node, dyn, one, alt)
        two = build(root / "two", deps)
        with redirect_stdout(StringIO()):
            need(verify(t, node, dyn, two, alt) == records, "repeat methods")
        for va, row in one[0].items():
            need(row[:4] == two[0][va][:4], "repeat graph")
        control = build(root / "control", deps, "amounts")
        with redirect_stdout(StringIO()):
            swapped, _ = trace(t, control[0], control[2], dyn)
        need(control[0][A][1] == one[0][A][1], "same caller bytes")
        for va, sym in swapped.items():
            unit = control[2][convert.SITES[va][0]]
            size = len(unit[2][sym][0])
            need(size == (293 if va == convert.MARGIN else 291) != t.fde_extent(va), "wrong method")
            print("amounts", hex(va), "wrong extent", size, "expected", t.fde_extent(va))
        print("two builds, 17 existing helpers, 5422 bytes, 84 fields, two unequal extents")


if __name__ == "__main__":
    main()
