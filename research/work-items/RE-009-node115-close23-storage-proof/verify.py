"""Offline RE-009. Run from the repository root with Python 3."""
import hashlib
import io
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo, FDE
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DISPLAY, BRIDGE = 0x16940b0, 0x1725fe0
WRITE = "_RNvNtCsgEmfK2I1SDS_4core3fmt5write"
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def one(values, name):
    items = list(values)
    check(len(items) == 1, name)
    return items[0]


def build(tmp):
    # Use the actual enum and impl without pulling in the asynchronous runtime.
    src = Path("src/node115-db/archive-block/async_reader.rs").read_text()
    def item(begin):
        pos = src.index(begin)
        return src[pos:src.index("\n}", pos)+2] + "\n"
    unit = "use std::fmt;\n" + item("pub enum ReaderError {") + item("impl fmt::Display for ReaderError {")
    (tmp / "reader.rs").write_text(unit)
    rust = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rust + ["--version"], text=True).strip(),
          "capstone", cs.__version__, "pyelftools", elftools.__version__)
    def compile_unit(*args):
        subprocess.run(rust + ["-O", "-C", "overflow-checks=yes", *args], cwd=tmp, check=True)
    vendor = Path("src/node115-base/vendor/anyhow-1.0.86/src/lib.rs").resolve()
    compile_unit("--edition=2018", "--crate-type=rlib", "--crate-name=anyhow",
                 "--cap-lints=allow", "--cfg", 'feature="std"', vendor)
    compile_unit("--edition=2021", "--crate-type=rlib", "--extern", "anyhow=libanyhow.rlib",
                 "--emit=obj=reader.o,link=libreader.rlib", "reader.rs")
    compile_unit("--edition=2021", "--crate-type=lib", "-L", ".", "--extern",
                 "reader=libreader.rlib", "--emit=obj", HERE / "bridge.rs")
    return [ELFFile(io.BytesIO((tmp / name).read_bytes())) for name in ("reader.o", "bridge.o")]


def rels(obj, section):
    rel = obj.get_section_by_name(".rela" + section.name)
    symbols = obj.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        idx = sym["st_shndx"]
        sec = obj.get_section(idx) if isinstance(idx, int) else None
        yield (r["r_offset"], r["r_info_type"], r["r_addend"], sym, sec)


def table_address(ro, base, offsets):
    # The first signed target implies the low byte of a candidate at each residue.
    first = DISPLAY + offsets[0]
    hits = []
    for residue in range(0, 256, 4):
        word = (first - base - residue) & 255
        for i, byte in enumerate(ro[residue::256]):
            if byte != word:
                continue
            pos = residue + i * 256
            if pos + 20 <= len(ro) and all(base + pos + v == DISPLAY + delta for v, delta in
                    zip(struct.unpack_from("<5i", ro, pos), offsets)):
                hits.append(base + pos)
    return one(hits, "dispatch")


def slot(entries, dest):
    return one((va for va, target in entries.items() if target == dest), "GOT")


def reject(reason, fn, *args):
    try:
        fn(*args)
    except ValueError as exc:
        check(str(exc) == reason, "unexpected control failure")
        print("rejected", reason)
        return
    raise ValueError("accepted corrupt " + reason)


def compare(start, raw, fields, target):
    check(len(raw) == len(target), "extent")
    diff = {i for i, (x, y) in enumerate(zip(raw, target)) if x != y}
    covered, closed = set(), set()
    print(hex(start), "object", raw.hex())
    for pos, kind, add, name, addr in fields:
        check(add == -4 and kind in (2, 9), "relocation")
        span = set(range(pos, pos+4))
        check(not span & covered and raw[pos:pos+4] == bytes(4), "overlap")
        covered |= span
        result = "open"
        if addr is not None:
            expected = struct.pack("<i", addr + add - (start + pos))
            check(target[pos:pos+4] == expected, "displacement")
            closed |= span
            result = f"{addr:#x} {expected.hex()}"
        print(f" +{pos:03x}", {2:"PC32", 9:"GOTPCREL"}[kind], name, add, result)
    check(diff <= covered, "nonrelocation")
    print("bytes", len(raw), "raw", len(raw)-len(diff), "with predictions",
          len(raw)-len(diff-closed), "fields", len(closed)//4, "/", len(fields),
          "remaining differing offsets", sorted(diff-closed))


def main(tmp):
    data = NODE.read_bytes()
    check(hashlib.sha256(data).hexdigest() == SHA, "digest")
    print("node115", SHA)
    elf = ELFFile(io.BytesIO(data))
    def section(name):
        sec = elf.get_section_by_name(name)
        return sec["sh_addr"], sec.data()
    base, ro = section(".rodata")
    text_va, text = section(".text")
    got, got_data = section(".got")
    entries = {p:a for p, info, a in struct.iter_unpack("<QQq", section(".rela.dyn")[1])
               if info == 8 and got <= p < got + len(got_data)}
    dw = elf.get_dwarf_info()
    eh = dw.eh_frame_sec
    cfi = CallFrameInfo(eh.stream, eh.size, eh.address, dw.structs, for_eh_frame=True)
    def body(addr, fde):
        entry = cfi._parse_entry_at(fde - eh.address)
        check(isinstance(entry, FDE) and entry["initial_location"] == addr, "FDE")
        n = entry["address_range"]
        code = text[addr-text_va:addr-text_va+n]
        ins = {x.address:x for x in MD.disasm(code, addr)}
        check(sum(x.size for x in ins.values()) == n, "decode")
        print(f"FDE {fde:#x} {addr:#x}+{n}")
        return code, ins
    reader, bridge = build(tmp)
    fmt = one((s for s in reader.iter_sections() if s.name.startswith(".text.") and
               "ReaderError" in s.name and "Display" in s.name), "formatter")
    name = fmt.name[6:]
    table = reader.get_section_by_name(".rodata." + name)
    offsets = []
    for pos, kind, add, sym, sec in rels(reader, table):
        check(kind == 2 and sec.name == fmt.name and pos == 4*len(offsets), "table RELA")
        offsets.append(add-pos)
        print(f"table +{pos:x} PC32 .text.ReaderError +{add:#x}")
    check(len(offsets) == 5 and table.data() == bytes(20), "table size")
    dispatch = table_address(ro, base, offsets)
    # Independent registered foundation symbol. Verify its disjoint target body.
    import json
    windows = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]
    witness = one((r for r in windows if r["component"] == "foundation" and
                   WRITE in r["label"].split()), "core fmt write")
    start = witness["start"]
    check(witness["end"] <= DISPLAY and hashlib.sha256(
        text[start-text_va:witness["end"]-text_va]).hexdigest() == witness["target_body_sha256"], "writer")
    writer = slot(entries, start)
    print("writer", witness["id"], hex(start))
    fields = []
    for pos, kind, add, sym, sec in rels(reader, fmt):
        label = sym.name or sec.name
        if kind == 9 and label == WRITE:
            addr = writer
        elif kind == 2 and sec.name == table.name:
            addr = dispatch
        elif kind == 2 and sec.name.startswith(".rodata.str"):
            at = sym["st_value"]
            literal = sec.data()[at:at+sym["st_size"]]
            loc = ro.find(literal)
            check(loc >= 0 and ro.find(literal, loc+1) < 0, "literal uniqueness")
            addr = base + loc
            print("template", hex(addr), repr(literal))
        else:
            check(kind == 2 and sec.name.startswith(".text."), "adapter")
            addr = None
        fields.append((pos, kind, add, label, addr))
    check(len(fields) == 16 and sum(x[-1] is None for x in fields) == 5, "field count")
    forward = bridge.get_section_by_name(".text.forward")
    (pos, kind, add, sym, sec), = rels(bridge, forward)
    check(kind == 9 and sym.name == name, "external Display symbol")
    relay = [(pos, kind, add, sym.name, slot(entries, DISPLAY))]
    # Read compared instructions only after predicting the fields.
    target, decoded = body(DISPLAY, 0xcc4a40)
    adapter, tail = body(BRIDGE, 0xcca080)
    compare(DISPLAY, fmt.data(), fields, target)
    compare(BRIDGE, forward.data(), relay, adapter)
    def rip(x):
        mem = one((o.mem for o in x.operands if o.type == cs.x86.X86_OP_MEM and
                   o.mem.base == cs.x86.X86_REG_RIP), "RIP")
        return x.address + x.size + mem.disp
    check(list(decoded.values())[6].mnemonic == "jmp" and
          list(decoded.values())[6].op_str == "rax", "indirect dispatch")
    ends = set()
    helpers = []
    for tag, delta in enumerate(offsets):
        pc = DISPLAY + delta
        refs = []
        while True:
            x = decoded[pc]
            check(not x.group(cs.CS_GRP_JUMP), "unexpected branch")
            if x.mnemonic in ("lea", "call") and "rip" in x.op_str:
                refs.append(rip(x))
            if x.mnemonic == "ret":
                ends.add(pc)
                break
            pc += x.size
        helper, template, call = refs
        helpers.append(helper)
        check(call == writer and template in [r[-1] for r in fields], "arm")
        print(f"tag {tag} +{delta:#x} template {template:#x} observed helper {helper:#x} ret {pc:#x}")
    check(len(ends) == 5 and tail[BRIDGE+3].mnemonic == "jmp" and
          entries[rip(tail[BRIDGE+3])] == DISPLAY, "returns or tail")
    # Observe helper binding separately. These are never placement inputs.
    check(helpers[0] == helpers[1] and helpers[3] != helpers[4], "helper sharing")
    check(fields[4][3] == fields[10][3], "String projection changed")
    def witness_at(a):
        row = one((r for r in windows if r["start"] == a), "helper catalogue")
        code = text[a-text_va:row["end"]-text_va]
        check(hashlib.sha256(code).hexdigest() == row["target_body_sha256"], "helper hash")
        return row
    for a in sorted(set(helpers)):
        print("helper", hex(a), witness_at(a)["id"])
    pads = []
    for a, fde in zip(helpers[3:], (0xcc4f10, 0xcc4d98)):
        code, ins = body(a, fde)
        last = list(ins.values())[-1]
        check(len(code) == 23 and last.mnemonic == "jmp" and last.size == 6, "pad thunk")
        pads.append((code[:-4], rip(last)))
    check(pads[0] == pads[1], "text adapter disagreement")
    pad = entries[pads[0][1]]
    check("9Formatter3pad" in witness_at(pad)["label"], "pad destination")
    print("shared pad", hex(pads[0][1]), "->", hex(pad), "prefix", pads[0][0].hex())
    _, caller = body(0x174c930, 0x107e8d8)
    site = 0x174c9e7
    seq = [x for a,x in caller.items() if site <= a <= 0x174ca0b]
    check([x.mnemonic for x in seq] == ["lea","mov","lea","lea","lea","lea","call"]
          and rip(seq[0]) == BRIDGE and seq[1].op_str == "qword ptr [rsp + 0x30], rax"
          and seq[5].op_str == "rcx, [rsp + 0x28]" and rip(seq[6]) == writer
          and ro[rip(seq[3])-base:rip(seq[3])-base+2] == b"\xc0\0", "message builder")
    print("message", hex(site), "->", hex(BRIDGE), "->", hex(DISPLAY))
    bad = bytearray(ro)
    bad[dispatch-base+4] ^= 1
    reject("dispatch", table_address, bad, base, offsets)
    swapped = dict(entries)
    swapped[writer] = DISPLAY
    reject("GOT", slot, swapped, start)
    print("PASS")


if __name__ == "__main__":
    Path("work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        main(Path(tmp))
