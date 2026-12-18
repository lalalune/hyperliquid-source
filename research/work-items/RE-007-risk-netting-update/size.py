"""Compile the sibling updates together, retaining the original licensed model on disk."""
from pathlib import Path
import re
import struct
import subprocess

from elftools.elf.elffile import ELFFile

from compare import P, elf, frame, need, uw

SRC = Path("src/node115-risk-leverage-update/l1/src")
BUILD = ["rustc", "+1.95.0", "--crate-name", "leverage_update_l1", "--edition=2021",
         "-O", "-Coverflow-checks=yes", "-Ccodegen-units=1"]
SIZE = 0x4483500
LEV = 0x44831a0
ALERT = 0x64e4ea8


def source(early):
    text = (SRC / "lib.rs").read_text()
    decl = "pub mod qtys;"
    load = "        let lev = u64::from(self.lev.get());\n"
    begin = "    fn margin(&self) -> Ntl {\n"
    need(all(text.count(s) == 1 for s in (decl, load, begin)), "model drift")
    if early:
        text = text.replace(load, "").replace(begin, begin + load)
    path = (SRC / "qtys/mod.rs").resolve()
    return text.replace(decl, f'#[path="{path}"] {decl}') + (P / "size.rs").read_text()


def independent_addition(root):
    """Generate the size addition with the existing impl_ntl subtraction macro."""
    qtys = root / "l1/src/qtys"
    qtys.mkdir(parents=True)
    for name in ("impl_ntl.rs", "impl_sz.rs"):
        (qtys / name).write_bytes((SRC / "qtys" / name).read_bytes())
    mod = (SRC / "qtys/mod.rs").read_text()
    # Reuse the MIT checked operator unchanged as an inherent method. Leave
    # leverage's AddAssign -> Add route in the original module.
    add = mod[mod.index("        impl std::ops::Add for"):mod.index("        impl std::ops::AddAssign")]
    method = add.replace("std::ops::Add for ", "").replace("            type Output = $t;\n", "")
    method = method.replace("fn add(", "pub fn add_margin(")
    sub = "        impl std::ops::SubAssign"
    need(mod.count(sub) == 1 and "pub fn add_margin(" in method, "quantity operators")
    (qtys / "mod.rs").write_text(mod.replace(sub, method + sub))
    text = source(True)
    attr = f'#[path="{(SRC / "qtys/mod.rs").resolve()}"] '
    need(text.count(attr) == text.count("agg.total + new") == 1, "size model")
    src = qtys.parent / "lib.rs"
    text = text.replace(attr, "").replace("agg.total + new", "agg.total.add_margin(new)")
    text = text.replace("[u8; 20]", "Address")
    for literal in ("[7; 20]", "[8; 20]", "[0x42u8; 20]"):
        text = text.replace(literal, f"Address({literal})")
    src.write_text(text + (P / "outer.rs").read_text())
    return src


def location(obj, name):
    """Follow the Location file pointer's own R_X86_64_64, including section addend."""
    with obj.open("rb") as stream:
        e = ELFFile(stream)
        body = e.get_section_by_name(name).data()
        table = e.get_section_by_name(".rela" + name)
        rel, = table.iter_relocations()
        need(len(body) == 24 and body[:8] == bytes(8) and rel["r_offset"] == 0
             and rel["r_info_type"] == 1, "Location pointer")
        sym = e.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"])
        strings = e.get_section(sym["st_shndx"]).data()
        off = sym["st_value"] + rel["r_addend"]
        n, line, col = struct.unpack_from("<QII", body, 8)
        need(0 <= off < off + n <= len(strings), "filename extent")
        return strings[off:off+n], line, col


def compile_pair(root, deps, early=True, split=False):
    root.mkdir()
    if split:
        src = independent_addition(root)
        deps = deps + ["--remap-path-prefix", f"{root}="]
    else:
        src = root / "lib.rs"
        src.write_text(source(early))
    obj = root / "size.o"
    subprocess.run(BUILD + deps + [src, "--crate-type=lib", "--emit=obj", "-o", obj], check=True)
    funcs = elf.functions(obj.read_bytes())
    result = {}
    for va, label in [(SIZE, "9on_change17h"), (LEV, "15update_leverage17h")]:
        name, = [n for n in funcs if label in n]
        result[va] = (*funcs[name], frame(obj, name))
    return result


# Dependencies only. The two hash calls share one DefaultHasher::write.
FIND = [0x647a958, 0x64df520, 0x647a970, 0x64df520, 0x647a850, 0x64df620, 0x647a940, 0x64df520]
HELPERS = {
    0x4717860: [0x4717440, 0x3ee6af0, 0x6493b48, 0x64df620],
    0x4717440: [0x45927a0],
    0x47172c0: [0x45927a0],
    0x3ee6af0: FIND,
    0x3ed2d10: FIND,
    0x45927a0: [],
}


def compare_helpers(t, target, root, shared, locations):
    paths = [root / folder / "size.o" for folder in ("joint", "repeat")]
    first, second = [elf.functions(path.read_bytes()) for path in paths]
    for va, destinations in HELPERS.items():
        symbol, = [name.removeprefix(".text.") for name, addr in shared.items() if addr == va]
        code, refs = first[symbol]
        f = frame(paths[0], symbol)
        need(second[symbol] == (code, refs) and f == frame(paths[1], symbol), "dependency rebuild")
        raw = t.read(va, t.fde_extent(va))
        g = target.frame(va)
        need(len(code) == len(raw) and all(f[k] == g[k] for k in f if k != "start"), "dependency frame")
        placed = bytearray(code)
        for r, dest in zip(refs, destinations, strict=True):
            name, off = r["symbol"], r["offset"]
            kind = 4 if dest in HELPERS else 9 if dest in (0x64df520, 0x64df620) else 2
            need(r["kind"] == kind and r["addend"] == -4 and r["width"] == 4
                 and code[off:off+4] == bytes(4), "dependency RELA")
            if kind == 2:
                need(locations.setdefault(dest, name) == name, "Location alias")
            if kind == 9:
                need(("panic_const_add_overflow" if dest == 0x64df520 else "panic_bounds_check") in name,
                     "panic slot role")
            need(shared.setdefault(name, dest) == dest, "dependency binding")
            struct.pack_into("<i", placed, off, shared[name]-va-off-4)
            print(hex(va), off, kind, hex(dest))
        metrics = elf.bp.compare(code, raw, elf.strip(refs))
        need(placed == raw and metrics["relocation_qualified"], "dependency placement")
        print(hex(va), "raw", metrics["raw_equal_bytes"], "placed", len(code), "CFA", f["cfa"].hex())
        print("object", code.hex())
        print("target", raw.hex())
        mask = {r["offset"] + k for r in refs for k in range(4)}
        for j in range(len(code)):
            bad = bytearray(raw)
            bad[j] ^= 1
            ok = elf.bp.compare(code, bytes(bad), elf.strip(refs))["relocation_qualified"]
            need(ok == (j in mask) and placed != bad, "dependency edit")
        print("rejected", len(code), "target edits by placement")
        need(all(t.read(va + shift, len(raw)) != raw for shift in (-1, 1)), "dependency shift")
        if va == 0x4717860:
            # The frequency-based prediction rejected by the RE-002 nested packet.
            alt = bytearray(placed)
            struct.pack_into("<i", alt, 145, 0x3ee69c0 - va - 149)
            need(alt != raw, "alternate find")
            print("rejected 0x3ee69c0 in place of 0x3ee6af0")
    need((len(shared), len(locations)) == (17, 8), "symbol counts")
    print("compared six helpers", len(shared), "total symbols", len(locations), "Location records")


def compare_pair(t, root, deps):
    print("size and leverage", elf.TARGET_SHA256, *BUILD, "<locked dependencies> lib.rs --crate-type=lib --emit=obj")
    sec = t.secs[".rela.dyn"]
    dyn = {o: v for o, k, v in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    need((dyn[ALERT], dyn[0x64df620]) == (0x4524e40, 0x1680cbf), "report and bounds GOT")
    for addr, suffix, line, col in [(0x648ba68, "qtys/impl_ntl.rs", 26, 1), (0x648bd40, "qtys/mod.rs", 833, 1),
                                    (0x648bb70, "qtys/impl_sz.rs", 9, 1), (0x6493b48, "indexmap/src/map.rs", 820, 30)]:
        n, l, c = struct.unpack("<QII", elf.rodata(t, addr+8, 16))
        need(elf.rodata(t, dyn[addr], n).decode().endswith(suffix) and (l, c) == (line, col), "Location")
        print("Location", hex(addr), suffix, line, col)
    late = compile_pair(root / "late", deps, False)
    print("late load", len(late[SIZE][0]), late[SIZE][0].hex())
    first = compile_pair(root / "early", deps)
    need(first == compile_pair(root / "again", deps), "sibling rebuild")
    need(len(late[SIZE][0]) == 858 and late[LEV][0] == first[LEV][0], "late-load control")
    target = uw.load_target()
    print("joint build --remap-path-prefix <tmp>/joint= <tmp>/joint/l1/src/lib.rs")
    joint = compile_pair(root / "joint", deps, split=True)
    need(joint == compile_pair(root / "repeat", deps, split=True), "joint rebuild")
    assignments = {}
    shared = {}
    locations = {}
    for va, count in [(SIZE, 864), (LEV, 851)]:
        code, refs, f = first[va]
        body, fields, unwind = joint[va]
        need((body, unwind) == (code, f) and elf.strip(fields) == elf.strip(refs), "code or RELA drift")
        raw = t.read(va, t.fde_extent(va))
        g = target.frame(va)
        need(len(raw) == len(code) == count and all(f[k] == g[k] for k in f if k != "start"), "frame")
        if va == SIZE:
            need(raw[0x192:0x196] == bytes.fromhex("4c897528") and raw[0x27e:0x282] == bytes.fromhex("4c897348"),
                 "size before aggregate")
        destinations = [0x4717860, 0x47172c0, 0x3ed2d10, 0x648ba68, ALERT,
                        0x648ba68 if va == SIZE else 0x648bd40, ALERT, 0x648bb70, ALERT,
                        0x648bb70, ALERT, 0x6493b48, 0x64df620]
        roles = ["get_mut", "4hash", "get_index_of"] + [".data.rel.ro", "quantity_alert"]*4 + [
            ".data.rel.ro", "panic_bounds_check"]
        placed = bytearray(code)
        mask = set()
        for x, dest, role, kind in zip(refs, destinations, roles, [4]*3 + [2,9]*5, strict=True):
            off = x["offset"]
            sym = x["symbol"]
            need(role in sym and x["kind"] == kind and x["width"] == 4 and x["addend"] == -4
                 and code[off:off+4] == bytes(4), "size reference")
            mask.update(range(off, off+4))
            struct.pack_into("<i", placed, off, dest-va-off-4)
            label = assignments.setdefault(sym, set())
            label.add(dest)
            print(hex(va), off, kind, role, hex(dest))
        # Check every symbol in both functions with ONE assignment, including
        # the two references to the same Ntl site within the size updater.
        linked = bytearray(body)
        for r, old, dest in zip(fields, refs, destinations, strict=True):
            name = r["symbol"]
            need((r["kind"], r["addend"], r["width"], r["offset"]) ==
                 (old["kind"], -4, 4, old["offset"]), "joint RELA")
            if r["kind"] == 2:
                need(name.startswith(".data.rel.ro."), "Location section")
                need(locations.setdefault(dest, name) == name, "unexpected Location alias")
            else:
                need(name.split("17h")[0] == old["symbol"].split("17h")[0], "changed external role")
            need(shared.setdefault(name, dest) == dest, "incompatible symbol placement")
            off = r["offset"]
            struct.pack_into("<i", linked, off, shared[name]-va-off-4)
        need(linked == raw, "joint placement")
        metrics = elf.bp.compare(code, raw, elf.strip(refs))
        need(placed == raw and metrics["relocation_qualified"] and len(mask) == 52, "placement")
        print(hex(va), "raw", metrics["raw_equal_bytes"], "outside", count-len(mask), "placed per field", count,
              "CFA", f["cfa"].hex(), "LSDA", f["lsda"])
        print("object", code.hex())
        print("target", raw.hex())
        for j in range(count):
            bad = bytearray(raw)
            bad[j] ^= 1
            ok = elf.bp.compare(code, bytes(bad), elf.strip(refs))["relocation_qualified"]
            need(ok == (j in mask) and placed != bad, "mask/placement control")
        print("rejected", count, "target edits by placement")
    conflicts = [v for v in assignments.values() if len(v)>1]
    need(conflicts == [{0x648ba68, 0x648bd40}], "shared Location conflict")
    print("Original operator control: no shared placement for addition Location", *map(hex, sorted(conflicts[0])))
    need(len(shared) == 9 and len(locations) == 4, "shared symbol count")
    print("joint placement 26 references, 9 symbols, 1715 bytes")
    need(dyn[0x64df520] == 0x1681da0, "overflow GOT")
    compare_helpers(t, target, root, shared, locations)
    for addr, name in sorted(locations.items()):
        record = location(root / "joint/size.o", name)
        need(record == location(root / "repeat/size.o", name), "Location rebuild")
        path, line, col = record
        n, l, c = struct.unpack("<QII", elf.rodata(t, addr+8, 16))
        original = elf.rodata(t, dyn[addr], n)
        if addr == 0x647a850:
            need(path.endswith(b"/indexmap-2.10.0/src/map/core.rs") and original.endswith(b"/indexmap/src/map/core.rs")
                 and (line, col) == (l, c) == (59, 35), "IndexMap core Location")
            print(hex(addr), "different IndexMap core path", line, col)
        elif addr in FIND:
            expected = {0x647a940: (90, 88, 9), 0x647a958: (91, 89, 9), 0x647a970: (1919, 1886, 29)}
            need(path.endswith(b"/hashbrown-0.15.4/src/raw/mod.rs")
                 and original.endswith(b"/hashbrown-0.15.2/src/raw/mod.rs")
                 and (line, l, col) == expected[addr] and col == c, "hashbrown version control")
            print(hex(addr), "hashbrown 0.15.4 vs 0.15.2 lines", line, l, "column", col)
        elif addr == 0x6493b48:
            need(path.endswith(b"/indexmap-2.10.0/src/map.rs") and path != original
                 and (line, col) == (l, c), "vendor path control")
            print(hex(addr), "different vendor path", line, col)
        elif addr == 0x648bd40:
            need(path == original and line != l and col == c, "module line control")
            print(hex(addr), path.decode(), "different line", line, l, "column", col)
        else:
            need(record == (original, l, c), "Location value")
            print(hex(addr), "same Location value", path.decode(), line, col)
    exe = root / "size-tests"
    subprocess.run(BUILD + deps + [root/"joint/l1/src/lib.rs", "--test", "-o", exe], check=True)
    out = subprocess.check_output([exe, "--test-threads=1"], text=True)
    print(re.sub(r"finished in [0-9.]+s", "finished", out).strip())
