"""Compile the sibling updates together, retaining the original licensed model on disk."""
from pathlib import Path
import re
import struct
import subprocess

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


def compile_pair(root, deps, early=True):
    root.mkdir()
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
    assignments = {}
    for va, count in [(SIZE, 864), (LEV, 851)]:
        code, refs, f = first[va]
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
    print("No shared placement for addition Location", *map(hex, sorted(conflicts[0])))
    exe = root / "size-tests"
    subprocess.run(BUILD + deps + [root/"early/lib.rs", "--test", "-o", exe], check=True)
    out = subprocess.check_output([exe, "--test-threads=1"], text=True)
    print(re.sub(r"finished in [0-9.]+s", "finished", out).strip())
