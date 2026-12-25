"""Predict the withdrawal tracker start RELA expressions from disjoint witnesses."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records, uleb

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x3689150
END = 0x3689382
PRIOR = HERE.parent / "RE-011-i3917-bridge-tracker-start"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def compile_tracker():
    out = ROOT / "work/bridge04-proof"
    subprocess.run(["cargo", "+1.95.0", "rustc", "-j2", "--offline", "--locked",
                    "--release", "--manifest-path", str(PRIOR / "probe/Cargo.toml"),
                    "--target-dir", str(out), "--", "-Csave-temps"], check=True)
    linked = ELFFile(io.BytesIO((out / "release/signature_pair_probe").read_bytes()))
    symbols = linked.get_section_by_name(".symtab")
    candidates = []
    for path in (out / "release/deps").glob("signature_pair_probe-*.rcgu.o"):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        if obj.get_section_by_name(".rela.text.a3689150"):
            candidates.append(obj)
    obj, = candidates
    section = obj.get_section_by_name(".text.a3689150")
    rela = obj.get_section_by_name(".rela.text.a3689150")
    table = obj.get_section(rela["sh_link"])
    rows = []
    for r in rela.iter_relocations():
        name = table.get_symbol(r["r_info_sym"]).name
        typ = r["r_info_type"]
        size = None
        if typ == 4 and name != "_Unwind_Resume":
            sym, = symbols.get_symbol_by_name(name)
            size = sym["st_size"]
        rows.append((r["r_offset"], typ, r["r_addend"], name, size))
    def linked_bytes(addr, size):
        offset, = linked.address_offsets(addr, size)
        linked.stream.seek(offset)
        return linked.stream.read(size)

    rows.sort()
    root, = symbols.get_symbol_by_name("a3689150")
    lit, loc = [symbols.get_symbol_by_name(name)[0] for _, typ, _, name, _ in rows if typ == 2]
    check(linked_bytes(lit["st_value"], lit["st_size"]) == b"Out of bounds access", "probe literal")
    address = loc["st_value"]
    path, = [r["r_addend"] for r in linked.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_offset"] == address and r["r_info_type"] == 8]
    n, line, col = struct.unpack("<QII", linked_bytes(address + 8, 16))
    check((linked_bytes(path, n), line, col) == (b"base/src/lib.rs", 171, 63), "probe location")
    lsda = obj.get_section_by_name(".gcc_except_table.a3689150")
    check(not obj.get_section_by_name(".rela.gcc_except_table.a3689150"), "LSDA relocations")
    eh = obj.get_section_by_name(".eh_frame").data()
    refs = {}
    for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations():
        symbol = table.get_symbol(r["r_info_sym"])
        if symbol["st_info"]["type"] == "STT_SECTION":
            name = obj.get_section(symbol["st_shndx"]).name
            if name in (section.name, lsda.name):
                check(r["r_info_type"] == 2 and r["r_addend"] == 0, "FDE PC32")
                refs[name] = r["r_offset"]
    pc = refs[section.name]
    check(refs[lsda.name] == pc+9 and eh[pc+8] == 4 and
          struct.unpack_from("<I", eh, pc+4)[0] == section.data_size, "object FDE linkage")
    print("object .eh_frame PC32 +0", refs)
    return section.data(), rows, linked_bytes(root["st_value"], root["st_size"]), lsda.data()


def decode(data, va):
    ins = list(md.disasm(data, va))
    check(sum(i.size for i in ins) == len(data), "incomplete decode")
    return ins


def direct(ins):
    return [(i.address, i.operands[0].imm) for i in ins
            if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM]


def rip(i):
    op, = [o for o in i.operands if o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP]
    return i.address + i.size + op.mem.disp


def predict(data, fdes):
    # No access to the tested FDE. Only use independent registered helper bodies.
    elf = ELFFile(io.BytesIO(data))
    sec = elf.get_section_by_name
    catalog = {w["start"]: w for w in json.loads(
        (ROOT / "research/catalogue/byte-coverage.json").read_bytes())["windows"]
               if w["target"] == "node115" and not START <= w["start"] < END}

    def read(a, n):
        off, = elf.address_offsets(a, n)
        return data[off:off+n]

    def helper(a, label):
        row = catalog[a]
        check(label in row["label"] and row["relocation_qualified"], label)
        check(row["end"] == fdes[a]["end"], "peer extent")
        body = read(a, row["end"] - a)
        check(hashlib.sha256(body).hexdigest() == row["target_body_sha256"], "peer digest")
        return decode(body, a)

    def edge(a, label, dest_label):
        (site, dest), = [(s, d) for s, d in direct(helper(a, label))
                      if dest_label in catalog.get(d, {}).get("label", "")]
        helper(dest, dest_label)
        print(f"peer {a:#x} call@{site:#x} -> {dest:#x} {dest_label}")
        return dest

    entry = edge(0x368acd0, "Raw signature tracker add", "Find or place a signature entry")
    drop = edge(0x3ca9720, "JSON reader", "BTreeMap")
    nested = edge(0x3f16a70, "Entry::or_default", "insert_entry")
    outer = edge(0x3f185e0, "Entry::or_default", "insert_entry")
    flat = edge(0x3f185e0, "Entry::or_default", "insert_mut")
    # Cross-check the drop specialization against the vacant insertion layout.
    iterator, = {d for _, d in direct(helper(drop, "BTreeMap"))}
    advance, = {d for _, d in direct(decode(read(iterator, fdes[iterator]["end"]-iterator), iterator))}
    def layout(a):
        body = decode(read(a, fdes[a]["end"]-a), a)
        sizes = {o.imm for i in body if i.mnemonic == "mov" for o in i.operands
                 if o.type == cs.CS_OP_IMM}
        offsets = {o.mem.disp for i in body for o in i.operands if o.type == cs.CS_OP_MEM}
        check(0x430 in sizes and {0x420, 0x42a} <= offsets, "tree layout")
    layout(nested)
    layout(advance)
    print(f"drop {drop:#x} -> {iterator:#x} -> {advance:#x} shares 0x430, +0x420/+0x42a with {nested:#x}")
    peers = [helper(a, "Entry::or_default") for a in (0x3f16a70, 0x3f185e0)]
    check(any(i.mnemonic == "imul" and i.operands[-1].imm == 104 for i in peers[1]), "outer stride")
    stride = [(i.mnemonic, i.op_str) for i in peers[0]]
    idx = stride.index(("lea", "rax, [rbx + rbx*2]"))
    check(stride[idx+1:idx+4] == [("shl", "rax, 5"), ("add", "rax, rcx"),
                                  ("add", "rax, 0x20")], "96 byte row, key prefix 32")
    refs = [[rip(i) for i in peer[-4:] if i.mnemonic in ("lea", "call")] for peer in peers]
    check(refs[0] == refs[1], "bounds references disagree")
    literal, location, expect = refs[0]
    check(read(literal, 20) == b"Out of bounds access", "literal")
    dyn = {r["r_offset"]: r["r_addend"] for r in sec(".rela.dyn").iter_relocations()
           if r["r_info_type"] == 8}
    length, line, col = struct.unpack("<QII", read(location+8, 16))
    check((read(dyn[location], length), line, col) ==
          (b"base/src/l1_map/entry.rs", 64, 17), "location")
    helper(dyn[expect], "expect_failed")
    cleanup_fn, = [a for a, w in catalog.items() if "16panic_in_cleanup" in w["label"]
                   and w["component"] == "foundation" and w["bytes"] == 20]
    helper(cleanup_fn, "panic_in_cleanup")
    got = sec(".got")
    cleanup, = [a for a, v in dyn.items() if v == cleanup_fn and
                got["sh_addr"] <= a < got["sh_addr"] + got["sh_size"]]
    print(f"shared bounds {literal:#x} {location:#x} GOT {expect:#x}->{dyn[expect]:#x} cleanup {cleanup:#x}->{cleanup_fn:#x}")
    rel = sec(".rela.plt")
    syms = elf.get_section(rel["sh_link"])
    slot, = [r["r_offset"] for r in rel.iter_relocations()
             if syms.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"]
    plt = sec(".plt")
    resume, = [i.address for i in decode(plt.data(), plt["sh_addr"])
               if i.mnemonic == "jmp" and i.operands[0].type == cs.CS_OP_MEM and rip(i) == slot]
    print(f"_Unwind_Resume PLT {resume:#x} -> slot {slot:#x}")
    converter, = [a for a, w in catalog.items() if "L1Map::from_iter from BTreeMap, 96-byte rows" in w["label"]]
    collect = edge(converter, "96-byte rows", "from_iter for an L1Map")
    check(any(i.mnemonic == "add" and i.op_str.endswith(", 0x60")
              for i in helper(collect, "from_iter")), "nested stride")
    return [entry, nested, converter, outer, flat, literal, location, expect, drop, resume, cleanup]


def compare(expected, actual, what):
    check(len(expected) == len(actual), what + " size")
    for k, (x, y) in enumerate(zip(expected, actual)):
        if x != y:
            raise ValueError(f"{what} +{k:#x}: expected {x:02x}, got {y:02x}")


def reject(expected, actual, offset, label):
    corrupt = bytearray(actual)
    corrupt[offset] ^= 1
    try:
        compare(expected, corrupt, label)
    except ValueError as err:
        print("rejected", err)
        return
    raise ValueError("missed corruption " + label)


def inspect_lsda(table, instructions):
    # LPStart omitted, indirect PC-relative signed 4-byte type, ULEB call sites.
    check(table[:2] == b"\xff\x9b" and table[3] == 1 and table[2]+3 == len(table)-4, "LSDA header")
    pos, end = 5, 5 + table[4]
    sites = []
    while pos < end:
        row = []
        for _ in range(4):
            val, pos = uleb(table, pos, end)
            row.append(val)
        sites.append(row)
    check(table[end:] == bytes.fromhex("7f000000000000"), "action/type/padding")
    print("LSDA (offset,length,landing pad,action)", sites)
    pads = {}
    for start, length, pad, action in sites:
        if pad:
            calls = [i.address-START for i in instructions if i.mnemonic == "call"
                     and start <= i.address-START < start+length]
            call, = calls
            pads[call] = pad, action
    check(pads == {0xb7: (0x219, 0), 0x21f: (0x22c, 1)}, "cleanup edges")


def main():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(hashlib.sha256(data).hexdigest() == SHA, "target digest")
    print("RE-011 #3917 node115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    elf = ELFFile(io.BytesIO(data))

    def read(a, n):
        off, = elf.address_offsets(a, n)
        return data[off:off+n]

    fdes = {f["start"]: f for f in eh_frame_records(data)[1]}
    frame = fdes[START]
    check(frame["end"] == END, "tracker extent")
    obj, rows, linked, lsda = compile_tracker()
    destinations = predict(data, fdes)
    # Bind roles to real object symbols, including the two different insert_entry instances.
    roles = [(4, "5entry17", 1017), (4, "12insert_entry", 448), (4, "9from_iter", 379),
             (4, "12insert_entry", 483), (4, "10insert_mut", 319), (2, "anon.", None),
             (2, "anon.", None), (9, "expect_failed", None), (4, "BTreeMap", 201),
             (4, "_Unwind_Resume", None), (9, "panic_in_cleanup", None)]
    print("object", obj.hex())
    print("linked", linked.hex())
    print("object LSDA", lsda.hex())
    check(len(obj) == 562 and len(lsda) == 40, "probe lengths")
    fields = {}
    for row, dest, role in zip(rows, destinations, roles, strict=True):
        off, typ, addend, name, size = row
        check((typ, size) == (role[0], role[2]) and role[1] in name and addend == -4, name)
        check(obj[off:off+4] == bytes(4), "nonzero RELA field")
        fields[off] = struct.pack("<i", dest + addend - (START + off))
        print(f"+{off:#05x} type={typ} A={addend} {name} size={size} -> {dest:#x} {fields[off].hex()}")
    # Compare a sequence of untouched section spans and evaluated ELF expressions.
    # No target bytes enter the expected stream.
    spans = []
    cursor = 0
    for off, value in fields.items():
        check(cursor <= off, "overlapping fields")
        compare(obj[cursor:off], linked[cursor:off], "linker changed code")
        spans.extend((obj[cursor:off], value))
        cursor = off+4
    spans.append(obj[cursor:])
    expected = b"".join(spans)
    target = read(START, END-START)
    table = read(frame["lsda"], len(lsda))
    print("target", target.hex())
    print(f'FDE {frame["fde"]:#x} LSDA {frame["lsda"]:#x}', table.hex())
    diff = [k for k, (x, y) in enumerate(zip(linked, target, strict=True)) if x != y]
    print("linked raw differences", len(diff), diff)
    compare(expected, target, "tracker")
    compare(lsda, table, "LSDA")
    ins = decode(target, START)
    boundaries = {i.address for i in ins}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in boundaries, "branch")
        if i.mnemonic == "call" or i.group(cs.CS_GRP_JUMP) or i.address-START in (0x23, 0x1e9):
            print(f"{i.address:#x} {i.mnemonic} {i.op_str}")
    inspect_lsda(table, ins)
    caller = 0x44d83f0
    wrapper = decode(read(caller, fdes[caller]["end"]-caller), caller)
    check((0x44d8443, START) in direct(wrapper), "withdrawal xref")
    for i in wrapper:
        if 0x44d8443 <= i.address <= 0x44d8452:
            print(f"{i.address:#x} {i.mnemonic} {i.op_str}")
    reject(expected, target, 0x25, "duplicate tag")
    reject(expected, target, 0x220, "drop displacement")
    reject(lsda, table, 13, "nested insertion landing pad")
    print("PASS 518 fixed + 11x4 RELA = 562/562 placed, LSDA 40/40, no masks")


if __name__ == "__main__":
    main()
