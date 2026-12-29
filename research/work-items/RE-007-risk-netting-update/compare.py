"""Static whole-function comparison plus tests of our Rust implementation only."""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

from cases import BASE, cases, ref

sys.path.insert(0, "research/work-items/RE-007-risk-margin-bin")
from check import elf, frame, need, uw

P = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
A = 0x448bc30
BUILD = ["rustc", "+1.95.0", "-O", "--edition=2021", str(P / "update.rs")]
CONSTANTS = [(0x451210, 16), (0x450170, 16), (0x459808, 8), (0x459360, 8), (0x458e50, 8)]
# Source line to target Location by arithmetic operation. This is a
# comparison of operand roles, never a normalization mask.
LINES = {56: ref.LOC_A, 64: ref.LOC_S, 72: ref.LOC_SIZE, 80: ref.LOC_SIZE,
         88: ref.LOC_SUB, 96: ref.LOC_SUB, 138: ref.LOC_NEG, 172: ref.LOC_QUOT,
         171: "checked-divisor"}
METHOD = 0x43cce10
MESSAGE, VTABLE = 0x7d3212, 0x648c598


def rows(name):
    with (BASE / name).open() as f:
        return list(csv.DictReader(f, delimiter="\t"))


def instructions(body, start):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(body, start))
    need(sum(i.size for i in ins) == len(body), "disassembly")
    return ins


def read_target(t):
    need(t.fde_extent(A) == 3317 and ref.SHA256 == elf.TARGET_SHA256, "extent")
    raw = t.read(A, 3317)
    ins = instructions(raw, A)
    for i, r in zip(ins, rows("function-rows.tsv"), strict=True):
        need((i.address, i.size, i.bytes.hex()) == (int(r["address"], 16), int(r["size"]), r["bytes"]), "row")
    for r in rows("callers.tsv"):
        a, c, n = int(r["caller_function"], 16), int(r["call_site"], 16), int(r["caller_bytes"])
        need(t.fde_extent(a) == n, "caller FDE")
        call, = [i for i in instructions(t.read(a, n), a) if i.address == c]
        need(call.mnemonic == "call" and call.operands[0].imm == A, "direct caller")
        print("caller", hex(a), n, hex(c), call.bytes.hex())
    sec = t.secs[".rela.dyn"]
    dyn = {o: v for o, k, v in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    for slot, dest in [(ref.SLOT_REPORT, 0x4524e40), (ref.SLOT_PANIC, 0x1680c30), (VTABLE+24, METHOD)]:
        need(dyn[slot] == dest, "dynamic edge")
        print("RELATIVE", hex(slot), hex(dest), t.fde_extent(dest))
    for r in rows("location-records.tsv"):
        loc = int(r["record"], 16)
        n, line, col = struct.unpack("<QII", elf.rodata(t, loc+8, 16))
        path = elf.rodata(t, dyn[loc], n).decode()
        need((path, line, col, dyn[loc]) == (r["file"], int(r["line"]), int(r["column"]),
                                            int(r["file_pointer"], 16)), "Location")
        print("Location", hex(loc), path, line, col)
    refs = []
    last = None
    uses = []
    for i in ins:
        if "rip" in i.op_str:
            dest = i.address + i.size + i.disp
            need(i.disp_offset == i.size-4 and struct.unpack("<i", i.bytes[-4:])[0] == i.disp, "disp32")
            refs.append(dict(pc=i.address, dest=dest, field=i.address-A+i.disp_offset, raw=i.bytes.hex()))
            if dest in ref.LOCATIONS:
                last = dest
            if i.mnemonic == "call":
                need(dest in (ref.SLOT_REPORT, ref.SLOT_PANIC) and last is not None, "call")
                uses.append((i.address, "report" if dest == ref.SLOT_REPORT else "panic", last))
                last = None
    need(uses == [(int(r["call_site"], 16), r["kind"], int(r["location_record"], 16))
                  for r in rows("location-use.tsv")], "Location pairings")
    need(len(ins) == 804 and len(refs) == 58 and sum(i.mnemonic == "call" for i in ins) == 24, "counts")
    need([(i.address, i.op_str) for i in ins if i.mnemonic == "div"] ==
         [(0x448c095, "r10"), (0x448c146, "r10d")], "divide")
    print("target", len(ins), "instructions", len(refs), "RIP operands")
    return raw, refs


def source_role(e, t, sym):
    if sym == "report":
        return ref.SLOT_REPORT
    if "unwrap_failed" in sym:
        return ref.SLOT_PANIC
    if "panic_const_div_by_zero" in sym:
        return "divide-panic"
    if sym.startswith(".LCPI"):
        s, = e.get_section_by_name(".symtab").get_symbol_by_name(sym)
        data = e.get_section(s["st_shndx"]).data()[s["st_value"]:]
        dest, = [a for a, n in CONSTANTS if data[:n] == elf.rodata(t, a, n)]
        return dest
    data = e.get_section_by_name(sym).data()
    if sym.startswith(".rodata."):
        need(data == elf.rodata(t, MESSAGE, 43) == b"called `Result::unwrap()` on an `Err` value", "message")
        return MESSAGE
    rs = e.get_section_by_name(".rela" + sym)
    r, = rs.iter_relocations()
    obj = e.get_section(rs["sh_link"]).get_symbol(r["r_info_sym"])
    need(r["r_info_type"] == 1 and r["r_addend"] == 0, "ABS64")
    sec = e.get_section(obj["st_shndx"])
    if len(data) == 32:
        need(data == elf.rodata(t, VTABLE, 32) and r["r_offset"] == 24 and "TryFromIntError" in sec.name,
             "vtable")
        return VTABLE
    n, line, col = struct.unpack("<QII", data[8:])
    need(r["r_offset"] == 0 and sec.data()[:n] == str(P / "update.rs").encode(), "source location")
    return LINES[line]


def build(t, obj):
    subprocess.run(BUILD + ["--crate-type=lib", "--emit=obj", "-o", obj], check=True)
    funcs = elf.functions(obj.read_bytes())
    name, = [k for k in funcs if "6update17h" in k]
    fmt, = [k for k in funcs if "TryFromIntError" in k]
    code, rel = funcs[name]
    ins = instructions(code, 0)
    by_field = {i.address+i.disp_offset: i for i in ins if "rip" in i.op_str}
    need(len(code) == 3340 and len(ins) == 816 and len(by_field) == len(rel) == 59, "source")
    need(sum(i.mnemonic == "call" for i in ins) == 25, "call count")
    with obj.open("rb") as f:
        e = ELFFile(f)
        for r in rel:
            off = r["offset"]
            i = by_field[off]
            need(i.disp_offset == i.size-4 and r["width"] == 4 and code[off:off+4] == bytes(4) and r["addend"] == -4
                 and r["kind"] == (9 if i.mnemonic == "call" else 2), "RELA")
            r.update(role=source_role(e, t, r["symbol"]), pc=i.address, raw=i.bytes.hex())
    return name, code, rel, frame(obj, name), funcs[fmt][0]


def verify_fields(raw, refs):
    for r in refs:
        f = r["field"]
        need(A+f+4+struct.unpack_from("<i", raw, f)[0] == r["dest"], "destination")


def main(write):
    t = elf.Target()
    print("RE-007 #3916", hex(A), elf.TARGET_SHA256, "capstone", cs.__version__)
    raw, refs = read_target(t)
    verify_fields(raw, refs)
    for r in refs:
        bad = bytearray(raw)
        bad[r["field"]] ^= 1
        try:
            verify_fields(bad, refs)
        except ValueError:
            continue
        raise ValueError("accepted operand edit")
    print("rejected", len(refs), "single-field edits")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        print("twice", *BUILD, "--crate-type=lib --emit=obj -o <temporary object>")
        first = build(t, Path(tmp) / "one.o")
        need(first == build(t, Path(tmp) / "two.o"), "rebuild")
        name, code, rel, f, fmt = first
        g = uw.load_target().frame(A)
        need(f["range"] == len(code) and g["range"] == len(raw) and f["cie"] == g["cie"] and
             all(h[k] is None for h in (f, g) for k in ("lsda", "personality")), "frames")
        print("object", len(code), code.hex())
        print("target", len(raw), raw.hex())
        print("CIE", f["cie"].hex(), "CFA source/target", f["cfa"].hex(), g["cfa"].hex())
        print("formatter source", len(fmt), fmt.hex(), "target", hex(METHOD), t.fde_extent(METHOD))
        src = Counter(r["role"] for r in rel)
        dst = Counter(r["dest"] for r in refs)
        print("extra object roles", dict(src-dst), "extra target roles", dict(dst-src))
        need(src-dst == {"checked-divisor": 1, "divide-panic": 1} and dst-src == {0x459360: 1}, "roles")
        print("fixture", *BUILD, "--cfg replay -o <temporary executable>")
        binary = Path(tmp) / "fixture"
        subprocess.run(BUILD + ["--cfg", "replay", "-o", binary], check=True)
        stats = cases(binary)
    result = dict(target_sha256=elf.TARGET_SHA256, start=A, end=A+len(raw), target_body_sha256=elf.sha(raw),
                  source_length=len(code), source_body_sha256=elf.sha(code), symbol=name, compiler=BUILD,
                  target_operands=refs, object_fields=rel, cases=stats)
    path = P / "comparison.json"
    record = json.dumps(result, indent=2) + "\n"
    if write:
        path.write_text(record, encoding="utf-8")
    need(path.read_text(encoding="utf-8") == record, "comparison drift")
    print("extent mismatch", len(code), "vs", len(raw), "no normalization")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    main(write)
    from store_check import compare_store
    compare_store(write)
