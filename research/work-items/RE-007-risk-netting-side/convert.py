"""Follow both conversion panic vtables from node #115's netting check."""
from io import BytesIO
from pathlib import Path
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile
from verify_side import A, decode, elf, need, uw

MARGIN, QUANTITY, UNIT = 0x4592980, 0x41d5100, 0x46dc890
ADAPTER, PAD, WRITE = 0x64078f8, 0x64df720, 0x64e00a0
PANIC = 0x64df6a0
EDGES = {
    MARGIN: [0x7d9ce8, 0x46e7c4, 0x7d9d45, PAD, 0x46e7c5, ADAPTER, 0x7d9d45,
             PAD, 0x46e7c2, WRITE, 0x46e84d],
    QUANTITY: [0x7c805b, 0x46e7c4, UNIT, 0x46e7c5, ADAPTER, UNIT, 0x46e7c2, 0x46e84d],
    UNIT: [0x7d9d45, PAD],
}
SITES = {
    MARGIN: ("convert", 0x8f, 0x2c5, 0x7db94c, 0x6493768, 0x6493638, 847),
    QUANTITY: ("qty", 0xe5, 0x2ea, 0x7c95fa, 0x6484120, 0x6482758, 848),
}
BUILD = ["rustc", "+1.95.0", "--crate-type=staticlib", "-O", "-Clto=thin", "-Ccodegen-units=2",
         "-Coverflow-checks=yes", "--edition=2021"]


def compile_units(root, limit):
    root.mkdir()
    src = Path(__file__).with_name("convert.rs")
    subprocess.run(BUILD + [f"-Cllvm-args=-import-instr-limit={limit}", src, "--out-dir", root], check=True)
    lib = root/"libconvert.a"
    units = {}
    for n in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
        if not n.startswith(("convert.convert.", "convert.core-")):
            continue
        b = subprocess.check_output(["ar", "p", lib, n])
        funcs = elf.functions(b)
        label, = ["core"] if n.startswith("convert.core-") else [k for k in ("convert", "qty") if k in funcs]
        need(label not in units, "duplicate unit")
        units[label] = b, ELFFile(BytesIO(b)), funcs
    return units


def pointers(obj, sec):
    table = obj.get_section_by_name(".symtab")
    for r in obj.get_section_by_name(".rela"+sec.name).iter_relocations():
        need((r["r_info_type"], r["r_addend"]) == (1, 0), "ABS64")
        s = table.get_symbol(r["r_info_sym"])
        yield r["r_offset"], s.name or obj.get_section(s["st_shndx"]).name.removeprefix(".text.")


def method(unit, entry):
    _, obj, funcs = unit
    code, refs = funcs[entry]
    message, vtable, location, panic = refs
    need([r["kind"] for r in refs] == [2, 2, 2, 9] and "unwrap_failed" in panic["symbol"], "panic call")
    need(all((r["width"], r["addend"]) == (4, -4) for r in refs), "site fields")
    ins = decode(code)
    need((ins[0].mnemonic, ins[0].op_str, ins[3].mnemonic, ins[3].operands[0].imm,
          ins[5].op_str, ins[8].mnemonic) == ("test", "rdi, rdi", "js", 9, "rax, rdi", "ret"), "i64 limit")
    need([r["offset"] for r in refs] == [13, 20, 27, 43] and len(code) == 47, "probe layout")
    sec = obj.get_section_by_name(vtable["symbol"])
    (at, symbol), = pointers(obj, sec)
    need(at == 24 and "TryFromIntError" in symbol and "Debug3fmt" in symbol, "local Debug")
    loc = obj.get_section_by_name(location["symbol"]).data()
    need(len(loc) == 24 and loc[16:24] != bytes(8), "Location")
    return symbol, sec.data(), obj.get_section_by_name(message["symbol"]).data(), loc[16:24], code


def bind(t, unit, va, dyn, ins, local=None):
    name, branch, pc, msg, vt, loc, line = SITES[va]
    symbol, data, message, coord, entry = local if local is not None else method(unit, name)
    need(ins[branch].mnemonic == "js" and ins[branch].operands[0].imm == pc, "negative input")
    for offset, dest in [(pc, msg), (pc+7, vt), (pc+14, loc), (pc+31, PANIC)]:
        i = ins[offset]
        need(i.mnemonic == ("call" if dest == PANIC else "lea"), "opcode")
        need(A+offset+i.size+struct.unpack("<i", i.bytes[-4:])[0] == dest, "caller operand")
        print("site", hex(A+offset), i.bytes.hex(), hex(dest))
    need(ins[pc+26].op_str == "esi, 0x2b" and len(message) == 43 and
         elf.rodata(t, msg, 43) == message, "unwrap literal")
    length, row, col = struct.unpack("<QII", elf.rodata(t, loc+8, 16))
    need(elf.rodata(t, dyn[loc], length).endswith(b"l1/src/qtys/mod.rs") and (row, col) == (line, 1), "Location")
    need(data == struct.pack("<4Q", 0, 0, 1, 0) == elf.rodata(t, vt, 32), "ZST")
    need([i for i in range(32) if vt+i in dyn] == [24] and dyn[vt+24] == va, "vtable method")
    other = SITES[QUANTITY if va == MARGIN else MARGIN][4]
    need(data == elf.rodata(t, other, 32) and dyn[other+24] != va, "swap")
    need(coord != struct.pack("<II", row, col), "different caller location")
    print(name, entry.hex(), message.hex(), "Location", struct.unpack("<II", coord), "target", row, col)
    print("table", hex(vt), data.hex(), "ABS64 +24", symbol, "RELATIVE", hex(va))
    return symbol


def data_at(obj, core, name):
    if name.startswith(".rodata."):
        return obj.get_section_by_name(name).data()
    sym, = core.get_section_by_name(".symtab").get_symbol_by_name(name)
    section = core.get_section(sym["st_shndx"])
    need(sym["st_value"] == 0 and sym["st_size"] == section.data_size, "whole object")
    return section.data()


def check(t, node, units, dyn):
    need(t.fde_extent(A) == 783, "netting FDE")
    ins = decode(t.read(A, 783))
    symbols = {va: bind(t, units[site[0]], va, dyn, ins) for va, site in SITES.items()}
    need(symbols[MARGIN] == symbols[QUANTITY], "local name control")
    return check_methods(t, node, units, dyn, symbols)


def check_methods(t, node, units, dyn, symbols, edges=EDGES, labels=None):
    bindings = {}
    core = units["core"][1]
    records = []
    for va, dests in edges.items():
        label = labels[va] if labels else (SITES[va][0] if va in SITES else "convert")
        b, obj, funcs = units[label]
        sym = symbols[va]
        code, refs = funcs[sym]
        raw = t.read(va, t.fde_extent(va))
        built = uw.Object(b)
        (_, sec, off, size), = [x for x in built.functions() if sym in x[0]]
        f, g = built.frame(sec, off), node.frame(va)
        need(len(raw) == size == len(code) == f["range"], "extent")
        for key in ("range", "cie", "personality", "cfa", "lsda", "types", "sites", "filters"):
            need(f[key] == g[key], (hex(va), key))
        placed = bytearray(code)
        for r, dst in zip(refs, dests, strict=True):
            p, name = r["offset"], r["symbol"]
            kind = 4 if dst == UNIT else 9 if dst in (PAD, WRITE) else 2
            need((r["kind"], r["width"], r["addend"]) == (kind, 4, -4) and code[p:p+4] == bytes(4), "RELA")
            need(bindings.setdefault(name, dst) == dst, "shared reference")
            if dst == UNIT:
                need(symbols.setdefault(UNIT, name) == name and "Debug" in name, "unit helper")
            elif dst in (PAD, WRITE):
                need(("Formatter3pad" if dst == PAD else "Write9write_str") in name, "GOT")
            else:
                payload = data_at(obj, core, name)
                need(payload == elf.rodata(t, dst, len(payload)), "literal or vtable")
                print("data", hex(dst), payload.hex())
                if dst == ADAPTER:
                    s, = core.get_section_by_name(".symtab").get_symbol_by_name(name)
                    need(len(payload) == 48 and [i for i in range(48) if dst+i in dyn] == [24, 32, 40], "adapter")
                    rels = list(pointers(core, core.get_section(s["st_shndx"])))
                    for (offset, method_name), (at, marker, target) in zip(rels, [
                        (24, "write_str", 0x1686bd0), (32, "write_char", 0x1686b70),
                        (40, "write_fmt", 0x168aa10)], strict=True):
                        need(offset == at and marker in method_name and "PadAdapter" in method_name
                             and dyn[ADAPTER+at] == target, "adapter binding")
                        if offset == 24:
                            need(bindings.setdefault(method_name, WRITE) == WRITE, "adapter alias")
                        print("adapter", at, marker, hex(target))
            struct.pack_into("<i", placed, p, dst-va-p-4)
            print("field", hex(va), p, kind, hex(dst))
        need(placed == raw, "exact placement")
        metrics = elf.bp.compare(code, raw, elf.strip(refs))
        need(metrics["relocation_qualified"], "masked comparison")
        print(hex(va), "raw", metrics["raw_equal_bytes"], "placed", size, "CFA", f["cfa"].hex())
        print("object", code.hex())
        print("target", raw.hex())
        for j in range(size):
            bad = bytearray(raw)
            bad[j] ^= 1
            masked = elf.bp.compare(code, bytes(bad), elf.strip(refs))
            in_field = any(r["offset"] <= j < r["offset"]+4 for r in refs)
            need(masked["relocation_qualified"] == in_field and placed != bad, "corruption")
        need(all(placed != t.read(va+d, size) for d in (-1, 1)), "shift")
        records.append((code, refs, f))
    return records


def main():
    t, node = elf.Target(), uw.load_target()
    sec = t.secs[".rela.dyn"]
    dyn = {o: v for o, k, v in struct.iter_unpack("<QQq", elf.rodata(t, sec["addr"], sec["size"])) if k == 8}
    print("RE-007 #3916 #115", elf.TARGET_SHA256)
    for slot, target in [(WRITE, 0x1686bd0), (PAD, 0x167fa70), (PANIC, 0x1680c30)]:
        need(dyn[slot] == target, "dynamic slot")
        print("RELATIVE", hex(slot), hex(target))
    print("source SHA256", elf.sha(Path(__file__).with_name("convert.rs").read_bytes()))
    print(*BUILD, "-Cllvm-args=-import-instr-limit=180 convert.rs twice, control 140")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        units = compile_units(root/"one", 180)
        records = check(t, node, units, dyn)
        again = compile_units(root/"two", 180)
        for i, label in enumerate(("convert", "qty", "convert")):
            if i < 2:
                need(method(again[label], label) == method(units[label], label), "repeat site")
                name = method(again[label], label)[0]
            else:
                name = records[1][1][2]["symbol"]
            obj = uw.Object(again[label][0])
            (_, sec, off, _), = [f for f in obj.functions() if name in f[0]]
            need(records[i] == (*again[label][2][name], obj.frame(sec, off)), "repeat build")
        control = compile_units(root/"control", 140)
        for entry in ("convert", "qty"):
            name = method(control[entry], entry)[0]
            b, r = control[entry][2][name]
            print("limit 140", entry, len(b), len(r), elf.sha(b))
            need((len(b), len(r)) == ((304, 10) if entry == "convert" else (293, 8)), "control")
    print("605 byte edits, six shifts and both method swaps rejected")


if __name__ == "__main__":
    main()
