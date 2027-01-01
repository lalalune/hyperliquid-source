"""RE-007 #3916. Compare unmodified rustc objects and follow both link graphs."""
import argparse
import io
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "research/work-items/RE-007-risk-margin-bin")
from check import elf, frame, need, read_build, uw

HERE = Path(__file__).resolve().parent
W = Path("work/risk-ratio")
ROOT, SHARE, STEP = 0x3DB8470, 0x44DCF80, 0x37C5BA0
RESERVE, GROW = 0x43BD910, 0x43BD550
UNWRAP, INDEX, ERROR = 0x1680C10, 0x1680CBF, 0x141E264
PLT = 0x63F0A50
QTY, PRODUCT, ORACLE = 0x648BA50, 0x648BB28, 0x648BA20
CAST, BIAS, LOW, HIGH, LAST = 0x451210, 0x450170, 0x459808, 0x459360, 0x458E50
SINK, BAD_PRODUCT, BAD_INDEX, BAD_ALLOC = 0x64E4EA8, 0x64DF830, 0x64DF620, 0x64DF498
# Expected destination or GOT slot, in offset order. No displacements are masked
# in the placement check. The instruction boundaries are rediscovered by Capstone.
EDGES = {
    ROOT: (STEP, SHARE, 0x64DF480, STEP, CAST, BIAS, LOW, HIGH, LOW, HIGH, LAST,
           RESERVE, QTY, SINK, QTY, SINK, PRODUCT, BAD_PRODUCT, ORACLE, BAD_INDEX,
           BAD_ALLOC, 0x64DF4A0, PLT),
    SHARE: (CAST, BIAS, LOW, HIGH, HIGH, LAST, PRODUCT, BAD_PRODUCT, QTY, SINK,
            QTY, SINK, ORACLE, BAD_INDEX),
    STEP: (0x646EBD8, BAD_PRODUCT, 0x646AA60, BAD_PRODUCT),
    RESERVE: (BAD_ALLOC, GROW, BAD_ALLOC),
    GROW: (0x64DF580, 0x64DF588, 0x64DF590, 0x64DF480),
    UNWRAP: (0x46E992, 0x64DF730),
    INDEX: (0x64E0A98, 0x4400EF, 0x64DF6B8),
    ERROR: (0x64DF6B0, 0x64DF490),
}
GOT = {
    0x64DF480: (0x6355830, "_rjem_malloc"), 0x64DF4A0: (0x635DE30, "_rjem_sdallocx"),
    0x64DF580: (0x635A790, "_rjem_rallocx"), 0x64DF588: (0x635A7A0, "_rjem_realloc"),
    0x64DF590: (0x63577F0, "_rjem_mallocx"), SINK: (0x4524E40, "4book5event"),
    BAD_PRODUCT: (UNWRAP, "6option13unwrap_failed"),
    BAD_INDEX: (INDEX, "18panic_bounds_check"), BAD_ALLOC: (ERROR, "raw_vec12handle_error"),
    0x64DF730: (0x1680E60, "9panicking5panic"), 0x64E0A98: (0x1689420, "7Display3fmt"),
    0x64DF6B8: (0x1680E80, "9panicking9panic_fmt"),
    0x64DF6B0: (0x141E280, "17capacity_overflow"), 0x64DF490: (0x141E251, "18handle_alloc_error"),
}
DIRECT = {STEP: "collections..btree..map..Iter", SHARE: "8call_mut17h",
          RESERVE: "do_reserve_and_handle", GROW: "finish_grow", PLT: "_Unwind_Resume"}
LITERALS = {
    CAST: struct.pack("<Q", 0x4530000043300000), BIAS: struct.pack("<dd", 2**52, 2**84),
    LOW: struct.pack("<d", -(2**63)), HIGH: struct.pack("<d", 2**63),
    LAST: struct.pack("<Q", 0x43DFFFFFFFFFFFFF),
    0x46E992: b"called `Option::unwrap()` on a `None` value",
    0x4400EF: b" index out of bounds: the len is \xc0\x12 but the index is \xc0\0",
}
NAV = "library/alloc/src/collections/btree/navigate.rs"
RUST = "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/"
LOCATIONS = {
    QTY: (0x43DF4B, "l1/src/qtys/impl_ntl.rs", 70, 1, "amounts.rs", 17, 32),
    PRODUCT: (0x44F75E, "l1/src/clearinghouse/clearinghouse.rs", 179, 98, "collector.rs", 39, 18),
    ORACLE: (0x448ED3, "l1/src/clearinghouse/oracle/oracle.rs", 433, 18, "collector.rs", 35, 28),
    0x646EBD8: (0x43A956, RUST + NAV, 534, 47, NAV, 534, 47),
    0x646AA60: (0x43A956, RUST + NAV, 161, 36, NAV, 161, 36),
}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def read(image, section, va, n):
    pos = image._offset(section, va)
    need(va + n <= image.secs[section]["address"] + image.secs[section]["size"], section)
    return image.data[pos:pos+n]


def relative(image):
    s = image.secs[".rela.dyn"]
    return {p: a for p, info, a in struct.iter_unpack(
        "<QQq", read(image, ".rela.dyn", s["address"], s["size"])) if info == 8}


def location(image, dynamic, va):
    fields = read(image, ".data.rel.ro", va, 24)
    size, line, column = struct.unpack_from("<QII", fields, 8)
    return read(image, ".rodata", dynamic[va], size).decode(), line, column


def check_plt(image, addr):
    ins = read(image, ".plt", addr, 6)
    need(ins[:2] == b"\xff\x25", "PLT jmp")
    slot = addr + 6 + struct.unpack_from("<i", ins, 2)[0]
    binary = ELFFile(io.BytesIO(image.data))
    reloc, = [r for r in binary.get_section_by_name(".rela.plt").iter_relocations()
              if r["r_offset"] == slot]
    sym = binary.get_section_by_name(".dynsym").get_symbol(reloc["r_info_sym"])
    need(reloc["r_info_type"] == 7 and sym.name == "_Unwind_Resume", "PLT import")
    return slot


def target_data(node):
    dynamic = relative(node)
    for slot, (callee, role) in GOT.items():
        need(dynamic[slot] == callee and callee in node.fdes, "GOT " + role)
        print("GOT", hex(slot), hex(callee), role, "extent", node.frame(callee)["range"])
    for va, (pointer, source, ln, col, *_) in LOCATIONS.items():
        need(dynamic[va] == pointer and location(node, dynamic, va) == (source, ln, col), "Location")
        print("Location", hex(va), hex(pointer), source, ln, col)
    for va, value in LITERALS.items():
        need(read(node, ".rodata", va, len(value)) == value, "literal")
        print("literal", hex(va), value.hex())
    need(check_plt(node, PLT) == 0x64EE178, "unwind PLT slot")
    need(node.fdes[0x4473D10]["end"] == 0x44770E5, "caller extent")
    for pc, dest in [(0x4474A92, ROOT), (0x4474AA2, 0x3CC5D00)]:
        need(node.body(pc, 5) == b"\xe8" + struct.pack("<i", dest - pc - 5), "caller")
    print("caller", hex(0x4474A92), node.body(0x4474A92, 21).hex(), "consumer 0x3cc5d00")


def role(dest):
    if dest in DIRECT:
        return 4, DIRECT[dest]
    if dest in GOT:
        return 9, GOT[dest][1]
    if dest in LOCATIONS:
        return 2, "anon."
    need(dest in LITERALS, "unknown destination")
    return 2, ".LCPI" if dest in (CAST, BIAS, LOW, HIGH, LAST) else ".Lanon."


def validate(addr, body, rel, raw):
    """Compare the recorded field with S + A - P, leaving source and target untouched."""
    metrics = elf.bp.compare(body, raw, elf.strip(rel))
    need(metrics["relocation_qualified"], "non-relocation difference")
    ins = list(MD.disasm(raw, addr))
    need(sum(i.size for i in ins) == len(body), "incomplete disassembly")
    operands = {}
    for i in ins:
        if i.mnemonic == "call" and i.imm_size:
            operands[i.address - addr + i.imm_offset] = (i.imm_size, i.operands[0].imm)
        for op in i.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                # Capstone 5.0.7 reports disp_size=2 for 66-prefixed movapd and
                # ucomisd. In these FDEs every RIP displacement ends the instruction.
                width = i.size - i.disp_offset
                need(width == 4 and struct.unpack_from("<i", i.bytes, i.disp_offset)[0]
                     == op.mem.disp, "RIP disp32")
                operands[i.address - addr + i.disp_offset] = (width, i.address + i.size + op.mem.disp)
    need(list(operands) == [r["offset"] for r in rel], "operand census")
    bindings = {}
    for r, dest in zip(rel, EDGES[addr], strict=True):
        off = r["offset"]
        kind, name = role(dest)
        need((r["kind"], r["addend"], r["width"]) == (kind, -4, 4), "RELA")
        need(name in r["symbol"] and bindings.setdefault(r["symbol"], dest) == dest, "symbol")
        need(int(r["resolved"], 16) == dest and operands[off] == (4, dest), "destination")
        need(body[off:off+4] == bytes(4), "object placeholder")
        need(raw[off:off+4] == struct.pack("<i", dest - 4 - addr - off), "placement")
    return dict(metrics, instructions=len(ins))


def controls(node, body, rel, raw):
    fields = {i for r in rel for i in range(r["offset"], r["offset"] + 4)}
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        masked = elf.bp.compare(body, bytes(bad), elf.strip(rel))["relocation_qualified"]
        need(masked == (i in fields), "mask control")
        if masked:
            try:
                validate(ROOT, body, rel, bytes(bad))
            except ValueError:
                continue
            raise ValueError("operand flip accepted")
    for delta in [-1, 1]:
        need(not elf.bp.compare(body, node.body(ROOT+delta, len(raw)), elf.strip(rel))[
            "relocation_qualified"], "boundary control")
    for i in range(len(rel)):
        renamed = rel.copy()
        renamed[i] = dict(rel[i], symbol="bad")
        try:
            validate(ROOT, body, renamed, raw)
        except ValueError:
            continue
        raise ValueError("bad symbol accepted")
    print("rejected", len(raw)-len(fields), "ordinary flips,", len(fields),
          "operand flips by placement,", len(rel), "renamed symbols and two boundary shifts")


def load_build(directory, name):
    funcs = read_build(directory, name)
    for group in ("rows.rows.", "core-", "alloc-"):
        for obj in directory.glob(f"{name}.{group}*.rcgu.o"):
            for symbol, (body, rel) in elf.functions(obj.read_bytes()).items():
                need(symbol not in funcs, "duplicate STT_FUNC")
                funcs[symbol] = body, rel, obj
    executable = uw.Image((directory/name).read_bytes())
    gather, = [s for s in funcs if "6gather17h" in s]
    _, (call,), _ = funcs[gather]
    need("SpecFromIterNested" in call["symbol"] and call["kind"] == 4, "gather call")
    dest = executable.symbols[gather] + call["offset"]
    need(dest + 4 + struct.unpack("<i", executable.body(dest, 4))[0]
         == executable.symbols[call["symbol"]], "linked gather call")
    return funcs, executable, relative(executable), {ROOT: call["symbol"]}


def check_build(build, addr, target, report):
    funcs, linked, dynamic, symbols = build
    sym = symbols[addr]
    body, rel, obj = funcs[sym]
    pc = linked.symbols[sym]
    compiled = linked.body(pc, len(body))
    need(elf.bp.compare(body, compiled, elf.strip(rel))["relocation_qualified"], "link drift")
    for r, dest in zip(rel, EDGES[addr], strict=True):
        off, name = r["offset"], r["symbol"]
        va = pc + off + 4 + struct.unpack_from("<i", compiled, off)[0]
        if dest in GOT:
            need(dynamic[va] == linked.symbols[name], "linked GOT")
            if report and dest in (SINK, 0x64DF480, 0x64DF4A0, 0x64DF580, 0x64DF588, 0x64DF590):
                print("unchecked body", name, "linked extent", linked.frame(dynamic[va])["range"])
        elif dest == PLT:
            check_plt(linked, va)
        elif dest in DIRECT:
            need(va == linked.symbols[name], "linked direct")
        elif dest in LITERALS:
            literal = LITERALS[dest]
            need(read(linked, ".rodata", va, len(literal)) == literal, "linked constant")
        else:
            need(va == linked.symbols[name], "linked Location symbol")
            path, ln, col = location(linked, dynamic, va)
            suffix, line, column = LOCATIONS[dest][-3:]
            expected = RUST + NAV if suffix == NAV else HERE.relative_to(Path.cwd()).as_posix() + "/" + suffix
            need((path, ln, col) == (expected, line, column), "source Location")
            if report:
                print("linked Location", path, ln, col, "for", hex(dest))
        callee = GOT[dest][0] if dest in GOT else dest
        if callee in EDGES:
            need(symbols.setdefault(callee, name) == name, "inconsistent callee")
    x, y = frame(obj, sym), linked.frame(pc)
    for source in [x, y]:
        need(uw.cause(source, target) in ("equal", "padding"), "unwind")
        need(source["sites"] == target["sites"] and source["filters"] == target["filters"], "LSDA")
    if report:
        print("unwind", hex(addr), uw.cause(x, target), uw.cause(y, target),
              "CFA", x["cfa"].hex(), target["cfa"].hex())
        if target["lsda"]:
            print("FDE", hex(target["fde"]), target["personality"], "LSDA",
                  hex(target["lsda_va"]), target["lsda"].hex(), target["sites"])
    return sym, body, rel, x


def linked_comparison(a, b):
    # Keep build-directory-sensitive metadata separate from code identity.
    x, y = a[1].data, b[1].data
    diff = []
    for left, right in zip(ELFFile(io.BytesIO(x)).iter_sections(),
                           ELFFile(io.BytesIO(y)).iter_sections(), strict=True):
        need(left.name == right.name, "linked section order")
        if left.data() != right.data():
            diff.append(left.name)
            need(left.name.startswith(".debug") or left.name == ".note.gnu.build-id",
                 "linked section differs: " + left.name)
    print("linked output SHA-256", elf.sha(x), elf.sha(y), "unequal sections", diff)


def classifier_control(node, build):
    funcs = read_build(W/"mode", "collector")
    sym = build[3][ROOT]
    test, rel, _ = funcs[sym]
    source, original, _ = build[0][sym]
    need(len(test) == len(source) and elf.strip(rel) == elf.strip(original), "classifier shape")
    raw = node.body(ROOT, len(source))
    changed = elf.bp.compare(test, raw, elf.strip(rel))["non_relocation_difference_offsets"]
    need(changed == [169, 170, 556, 557], "mode != 1 should differ in both loops")
    print("mode != 1 control", len(test), elf.sha(test), "differences", changed)
    print("control object", test.hex())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print(HERE.name, "node #115", uw.SHA256, "Capstone", capstone.__version__)
    node = uw.load_target()
    target_data(node)
    rebuilding = args.rebuild or args.write
    if rebuilding:
        a, b = [load_build(W/("rebuild-"+s), "collector") for s in "ab"]
        linked_comparison(a, b)
        classifier_control(node, a)
        tests = load_build(W/"rebuild-b", "fixtures")
    else:
        saved = json.loads((HERE/"records.json").read_text())["records"]
        stored = (HERE/"bodies.bin").read_bytes()
    bodies, records = bytearray(), []
    for index, addr in enumerate(EDGES):
        want = node.frame(addr)
        raw = node.body(addr, want["range"])
        if rebuilding:
            output = check_build(a, addr, want, True)
            need(output == check_build(b, addr, want, False), "second clean output")
            sym, body, rel, _ = output
            other, code, operands, _ = check_build(tests, addr, want, False)
            need(body == code and elf.strip(rel) == elf.strip(operands), "fixture codegen")
            validate(addr, code, elf.resolve(operands, raw, addr), raw)
            print("fixture", hex(addr), other)
            rel = elf.resolve(rel, raw, addr)
        else:
            row = saved[index]
            sym, rel = row["symbol"], row["relocations"]
            body = stored[len(bodies):len(bodies)+len(raw)]
        result = validate(addr, body, rel, raw)
        print(hex(addr), sym, len(raw), "raw", result["raw_equal_bytes"], "outside",
              result["non_relocation_bytes"], "RELA", len(rel), "instructions", result["instructions"])
        print("object", body.hex())
        print("target", raw.hex())
        if addr == ROOT:
            need((len(raw), result["instructions"], result["raw_equal_bytes"]) == (1299, 293, 1209), "extent")
            controls(node, body, rel, raw)
        records.append(dict(start=addr, end=addr+len(raw), symbol=sym, source_offset=len(bodies),
                            source_body_sha256=elf.sha(body), target_body_sha256=elf.sha(raw),
                            relocations=rel, **result))
        bodies.extend(body)
    data = dict(work_item=HERE.name, target="node115", sha256=uw.SHA256, records=records)
    for name, blob in [("bodies.bin", bodies), ("records.json", (json.dumps(data, indent=2, sort_keys=True)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(blob)
        need((HERE/name).read_bytes() == blob, name)
        print(name, elf.sha(blob))


if __name__ == "__main__":
    main()
