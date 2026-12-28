"""RE-010 #3924. Rebuild the HIP3 lookup error path in one Rust object."""
import io
import json
import os
import struct
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
import unwind_compare_115 as u

check = u.require
HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
BASE = ITEMS / "RE-010-node115-error-drop-copies"
SOURCE = ITEMS / "RE-005-node115-error-drop-glue/candidate/src"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CARGO = ["cargo", "+1.95.0"]
OPTIONS = ["--release", "--locked", "--offline", "--jobs", "4", "--quiet"]
PATH = "l1/src/dex_registry/clearinghouses.rs"
# Section, address, full size and identifying Rust symbol fragment.
CODE = {
    ".lookup": (0x446AF70, 254, "lookup"),
    ".lookup_mut": (0x446B070, 254, "lookup_mut"),
    ".drop_error": (0x44E0810, 842, "drop_in_place$LT$node115_error_drop..Error$GT"),
    ".io_error": (0x44E1180, 206, "drop_in_place$LT$std..io..error..Error$GT"),
    ".nested": (0x44E41B0, 226, "drop_in_place$LT$node115_error_drop..tm..T$GT"),
    ".debug_fmt": (0x46EF6D0, 58, "Error$u20$as$u20$core..fmt..Debug$GT$3fmt"),
    ".forward": (0x46DD810, 9, "$RF$T$u20$as$u20$core..fmt..Display$GT$3fmt"),
}
# Destination in constrained link -> destination in #115. Other fields must agree.
MOVES = {0x64DF498: 0x64E28A0, 0x64DF4A8: 0x64DF6F0, 0x64DF4B0: 0x64DF9F8,
         0x64DF4B8: 0x64DF6A0, 0x434C3E: 0x43B857}
IMPORTS = {0x64DF498: "render", 0x64DF4A0: "_rjem_sdallocx", 0x64DF4A8: "3fmt5write",
           0x64DF4B0: "bcmp", 0x64DF4B8: "13unwrap_failed", 0x64DF4C0: "16panic_in_cleanup"}
SHARED = {0x648B990: 0x434C18, 0x648B9A8: 0x434C18, 0x648C5F8: 0x44E0810, 0x648C610: 0x46EF6D0}
NATIVE = {**SHARED, 0x64E6A68: 0x446AF70, 0x64E6C18: 0x446B070, 0x64E28A0: 0x46EF710,
          0x64DF4A0: 0x635DE30, 0x64DF6F0: 0x1680500, 0x64DF6A0: 0x1680C30,
          0x64DF4C0: 0x1680CAB, 0x64EFA28: 0x5CAD7B0}


def compile_model(tmp, test=False, original=False):
    model = tmp / "model"
    src = model / "src"
    src.mkdir(parents=True, exist_ok=True)
    for name in ["Cargo.toml", "Cargo.lock"]:
        (model/name).write_bytes((BASE/name).read_bytes())
    tags = (SOURCE/"tags.rs").read_text(encoding="utf-8")
    check(tags.count("E0([u64; 11])") == 1, "layout input")
    (src/"tags.rs").write_text(tags if original else tags.replace("E0([u64; 11])", "E0([u128; 6])"), encoding="utf-8")
    (src/"lib.rs").write_text((SOURCE/"lib.rs").read_text(encoding="utf-8")+'include!("registry.rs");\n', encoding="utf-8")
    source = (HERE/"registry.rs").read_text(encoding="utf-8")
    if original:
        source = "\n".join(line for line in source.splitlines() if not line.startswith("const _: () = assert"))
    (src/"registry.rs").write_text(source, encoding="utf-8")
    env = dict(os.environ, CARGO_HOME=str(tmp/"home"), CARGO_TARGET_DIR=str(tmp/"target"))
    if test:
        subprocess.run([*CARGO, "test", "--lib", *OPTIONS], cwd=model, env=env,
                       check=True, stdout=sys.stderr)
    subprocess.run([*CARGO, "rustc", *OPTIONS, "--", "-Awarnings",
                    "--remap-path-prefix=src/registry.rs="+PATH], cwd=model, env=env, check=True)
    archive = tmp/"target/release/libnode115_error_drop.a"
    entries = subprocess.check_output(["ar", "t", archive], text=True).splitlines()
    member, = [x for x in entries if ".node115_error_drop." in x and x.endswith("-cgu.0.rcgu.o")]
    raw = subprocess.check_output(["ar", "p", archive, member])
    if original:
        return u.Object(raw)
    (tmp/"model.o").write_bytes(raw)
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    lld = Path(sysroot)/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    subprocess.run([lld, "-flavor", "gnu", "-shared", "-Bsymbolic", "--no-relax", "--gc-sections",
                    "--emit-relocs", "-T", HERE/"group.ld", "model.o", "-o", "group"], cwd=tmp, check=True)
    return u.Object(raw), ELFFile(io.BytesIO((tmp/"group").read_bytes()))


def read(node, name, pc, size):
    off = node._offset(name, pc)
    check(size > 0 and node._offset(name, pc+size-1) == off+size-1, "data range")
    return node.data[off:off+size]


def dynamic(elf, target):
    expected = {k: (8, "", v) for k, v in (NATIVE if target else SHARED).items()}
    if target:
        expected[0x64DF9F8] = (6, "bcmp", 0)
    else:
        expected.update({k: (6, v, 0) for k, v in IMPORTS.items()})
        expected[0x64EFA28] = (1, "rust_eh_personality", 0)
    expected[0x64EE178] = (7, "_Unwind_Resume", 0)
    records = {}
    for name in [".rela.dyn", ".rela.plt"]:
        section = elf.get_section_by_name(name)
        syms = elf.get_section(section["sh_link"])
        for addr, info, add in struct.iter_unpack("<QQq", section.data()):
            if addr in expected:
                symbol = syms.get_symbol(info >> 32).name
                kind, suffix, dest = expected[addr]
                check(addr not in records and (info & 0xffffffff, add) == (kind, dest), "dynamic record")
                check((symbol.endswith(suffix) if suffix else info >> 32 == 0), "dynamic symbol")
                records[addr] = [kind, symbol, add]
    check(records.keys() == expected.keys(), "missing dynamic binding")
    return records


def unwind(node, obj, index, pc):
    f = node.frame(pc)
    check(u.cause(obj.frame(index, 0), f) == "equal", "unwind semantics")
    va, common, table = f["fde"], f["cie_va"], f["lsda_va"]
    sh, start, end, (com, _), base = obj._sites[index, 0]
    frame, cie = bytearray(obj.section(sh)[start:end]), bytearray(com)
    rels = obj.relocations(sh)
    check(obj.place(rels[start+8]) == (index, 0), "frame code")
    check(struct.unpack_from("<I", frame, 4)[0] == start+4-base, "CIE reference")
    struct.pack_into("<Ii", frame, 4, va+4-common, pc-va-8)
    lsda = None
    if table is not None:
        check(obj.symbol(rels[base+19][1]) == "DW.ref.rust_eh_personality", "personality")
        sec, offset = obj.place(rels[start+17])
        blob = obj.section(sec)
        check(not offset and read(node, ".gcc_except_table", table, len(blob)) == blob, "LSDA")
        lsda = blob.hex()
        struct.pack_into("<i", frame, 17, table-va-17)
        struct.pack_into("<i", cie, 19, 0x64EFA28-common-19)
    check(frame == node._record_bytes(va) and cie == node._record_bytes(common), "raw frame")
    return dict(fde=va, cie=common, lsda=table, frame=frame.hex(), common=cie.hex(), exception=lsda)


def destination(data, pc, at):
    return pc+at+4+struct.unpack_from("<i", data, at)[0]


def text(node, obj, elf, name):
    pc, size, fragment = CODE[name]
    index, = [s for names, s, off, length in obj.functions()
              if not off and length == size and len(names) == 1 and fragment in names[0]
              and (not name.startswith(".lookup") or names == [fragment])]
    raw = obj.section(index)
    output = elf.get_section_by_name(name)
    linked = output.data()
    native = node.body(pc, size)
    symbol, = [x for x in elf.get_section_by_name(".symtab").iter_symbols()
               if x["st_info"]["type"] == "STT_FUNC" and x["st_value"] == pc]
    check(fragment in symbol.name and symbol["st_size"] == node.frame(pc)["range"] == size, "FUNC and FDE")
    check(output["sh_addr"] == pc and len(linked) == len(raw) == size, "extent")
    fields = obj.relocations(index)
    rel = elf.get_section_by_name(".rela"+name)
    linked_rels = {r["r_offset"]-pc: r["r_info_type"] for r in rel.iter_relocations()}
    check(len(fields) == rel.num_relocations() and linked_rels == {k: v[0] for k, v in fields.items()},
          "retained relocation types")
    placed, fixed, rows = bytearray(linked), bytearray(linked), []
    for at, (kind, sym, add) in sorted(fields.items()):
        check(kind in (2, 4, 9) and 0 <= at <= size-4 and raw[at:at+4] == bytes(4), "object field")
        address = destination(linked, pc, at)
        label = obj.symbol(sym)
        if kind == 9:
            check(label.endswith(IMPORTS[address]) and add == -4, "GOT")
        elif kind == 4 and label == "_Unwind_Resume":
            check(address == 0x63F0A50 and add == -4, "resume PLT")
        else:
            sec = obj.syms[sym][2]
            check(sec and (kind == 2 or "drop_in_place" in label), "local definition")
            if kind == 4:
                check(address in [CODE[k][0] for k in (".drop_error", ".io_error", ".nested")], "drop target")
        fixed[at:at+4] = bytes(4)
        dest = MOVES.get(address, address)
        struct.pack_into("<i", placed, at, dest-pc-at-4)
        rows.append([at, kind, add, label, address, dest])
    check(fixed == raw and placed == native, "fixed bytes or placed text")
    for at, _, _, _, _, dest in rows:
        bad = placed.copy()
        struct.pack_into("<i", bad, at, dest+8-pc-at-4)
        check(bad != native, "wrong binding")
    for wrong in (pc-1, pc+1):
        check(node.body(wrong, size) != placed, "start control")
    for at in range(size):
        placed[at] ^= 1
        check(placed != native, "mutated instruction")
        placed[at] ^= 1
    return dict(pc=pc, raw=raw.hex(), linked=linked.hex(), placed=placed.hex(), fields=rows,
                raw_equal=sum(x == y for x, y in zip(raw, native)), fixed=size-4*len(fields),
                linked_equal=sum(x == y for x, y in zip(linked, native)), frame=unwind(node, obj, index, pc))


def data(node, elf):
    items = {}
    for name, addr, size in [(".tables", 0x7CFC80, 900), (".message", 0x7D3212, 43),
                             (".location", 0x648B990, 24), (".loc_mut", 0x648B9A8, 24),
                             (".vtable", 0x648C5F8, 32)]:
        sec = elf.get_section_by_name(name)
        region = ".rodata" if addr < 0x1000000 else ".data.rel.ro"
        check(sec["sh_addr"] == addr and sec.data() == read(node, region, addr, size), name)
        items[name] = sec.data().hex()
    strings = elf.get_section_by_name(".strings")
    check(strings["sh_addr"] == 0x434C18 and strings.data() == PATH.encode()+b"\0\xc0\0", "strings")
    check(read(node, ".rodata", 0x434C18, 37) == strings.data()[:37], "path")
    check(read(node, ".rodata", 0x43B857, 2) == strings.data()[38:], "format")
    items["strings"] = strings.data().hex()
    check(items[".location"] != items[".loc_mut"], "location substitution")
    check(struct.unpack("<4Q", bytes.fromhex(items[".vtable"])) == (0, 112, 16, 0), "layout")
    cells = elf.get_section_by_name(".rela.tables")
    check(cells.num_relocations() == 225, "table length")
    for i, r in enumerate(cells.iter_relocations()):
        symbol = elf.get_section(cells["sh_link"]).get_symbol(r["r_info_sym"])
        check(r["r_info_type"] == 2 and r["r_offset"] == 0x7CFC80+4*i and
              symbol["st_value"] == 0x44E0810, "drop table")
    entry = elf.get_section_by_name(".plt").data()[16:22]
    check(entry == read(node, ".plt", 0x63F0A50, 6) and entry[:2] == b"\xff\x25" and
          destination(entry, 0x63F0A50, 2) == 0x64EE178, "resume jump")
    items["resume"] = entry.hex()
    return items


def compare(node, obj, elf):
    functions = {key: text(node, obj, elf, key) for key in CODE}
    for key, other in [(".lookup", ".lookup_mut"), (".lookup_mut", ".lookup")]:
        body = bytearray.fromhex(functions[key]["placed"])
        wrong = functions[other]["fields"][4][-1]
        pc = CODE[key][0]
        struct.pack_into("<i", body, 209, wrong-pc-213)
        check(body != node.body(pc, len(body)), "wrong Location")
    return dict(functions=functions, data=data(node, elf), dynamic=dynamic(elf, False))


def selectors(node, lookup):
    """Compare each inline panic sequence using only the lookup object's four fields."""
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    from capstone.x86 import X86_OP_MEM, X86_REG_RIP

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    result = {}
    template = bytes.fromhex(lookup["raw"])[186:227]
    fields = [(at-186, dest) for at, _, _, _, _, dest in lookup["fields"] if 186 <= at < 227]
    check(fields == [(9, 0x7D3212), (16, 0x648C5F8), (23, 0x648B990), (37, 0x64DF6A0)], "panic sites")
    for pc, size in [(0x2947FF0, 1801), (0x52564E0, 1775), (0x5256BD0, 1775)]:
        check(node.frame(pc)["range"] == size, "selector extent")
        code = node.body(pc, size)
        instructions = list(md.disasm(code, pc))
        check(sum(i.size for i in instructions) == size, "selector disassembly")
        calls, blocks, drops = [], [], []
        for i in instructions:
            if i.mnemonic == "call" and i.op_str == "0x44e0810":
                drops.append(i.address)
            for arg in i.operands:
                if arg.type != X86_OP_MEM or arg.mem.base != X86_REG_RIP:
                    continue
                dest = i.address+i.size+arg.mem.disp
                if dest == 0x64E6A68 and i.mnemonic == "call":
                    calls.append(i.address)
                if dest == 0x648C5F8 and i.mnemonic == "lea":
                    start = i.address-13
                    expected = bytearray(template)
                    for off, target in fields:
                        struct.pack_into("<i", expected, off, target-start-off-4)
                    check(node.body(start, 41) == expected, "inline panic")
                    wrong = expected.copy()
                    struct.pack_into("<i", wrong, 23, 0x648B9A8-start-27)
                    check(node.body(start, 41) != wrong, "mutable Location in selector")
                    expected[4] ^= 1
                    check(node.body(start, 41) != expected, "wrong tag")
                    blocks.append([start, node.body(start, 41).hex()])
        check((len(calls), len(blocks), len(drops)) == (2, 3, 4), f"{pc:x} {calls} {len(blocks)} {drops}")
        f = node.frame(pc)
        for (start, _), drop in zip(blocks, reversed(drops[1:]), strict=True):
            check((start+6-pc, 35, drop-6-pc, 0) in f["sites"], "unwrap cleanup")
            check(node.body(drop-6, 6).hex() == "4889c34889e7", "cleanup argument")
            check((drop-3-pc, 8, drop+7-pc, 1) in f["sites"], "nested panic")
            panic = node.body(drop+7, 6)
            check(panic[:2] == b"\xff\x15" and destination(panic, drop+7, 2) == 0x64DF4C0, "abort")
        result[pc] = dict(size=size, digest=sha256(code).hexdigest(), calls=calls, blocks=blocks,
                          drops=drops, lsda=f["lsda_va"], sites=f["sites"])
    return result


def invalid_dex(node):
    base = 0x7D8C1C
    display = 0x46EF710
    check(node.frame(display)["range"] == 14879, "Display extent")
    header = node.body(display, 23)
    check(header[:7].hex() == "4883ec380fb707" and destination(header, display, 10) == base and
          header[14:].hex() == "486304814801c8ffe0", "Display tag switch")
    raw = read(node, ".rodata", base+342*4, 4)
    arm = base+struct.unpack("<i", raw)[0]
    code = node.body(arm, 29)
    check(arm == 0x46F0D64 and code[:14].hex() == "488b3e488b4608488b4018488d35" and
          code[18:].hex() == "ba100000004883c438ffe0", "formatter call")
    message = destination(code, arm, 14)
    literal = read(node, ".rodata", message, 16)
    check(message == 0x4558A0 and literal == b"Invalid perp DEX", "tag 342")
    return dict(header=header.hex(), cell=raw.hex(), arm=arm, code=code.hex(), message=message,
                literal=literal.decode())


def negative(obj, positive):
    """A matching destructor alone does not determine the error layout."""
    funcs = {names[0]: obj.section(sec) for names, sec, off, size in obj.functions() if not off}
    drop, = [blob for name, blob in funcs.items() if CODE[".drop_error"][2] in name]
    check(drop.hex() == positive["functions"][".drop_error"]["raw"], "same destructor control")
    table, = [obj.section(i) for i in range(len(obj.sh))
              if obj.section_name(i).startswith(".data.rel.ro.") and len(obj.section(i)) == 32]
    check(struct.unpack("<4Q", table) == (0, 96, 8, 0), "original layout")
    check(len(funcs["lookup"]) == len(funcs["lookup_mut"]) == 262, "original lengths")
    return dict(vtable=table.hex(), lookup=funcs["lookup"].hex(), lookup_mut=funcs["lookup_mut"].hex(),
                drop_sha256=sha256(drop).hexdigest())


def main():
    node = u.load_target()
    check(sha256(node.data).hexdigest() == SHA, "target digest")
    with TemporaryDirectory(dir="work") as a, TemporaryDirectory(dir="work") as b:
        result = compare(node, *compile_model(Path(a).resolve(), True))
        check(result == compare(node, *compile_model(Path(b).resolve(), False)), "two independent builds")
        result["original"] = negative(compile_model(Path(b).resolve(), original=True), result)
    result.update(target=SHA, native=dynamic(ELFFile(io.BytesIO(node.data)), True),
                  selectors=selectors(node, result["functions"][".lookup"]), display=invalid_dex(node))
    inputs = [BASE/"Cargo.toml", BASE/"Cargo.lock", SOURCE/"lib.rs", SOURCE/"tags.rs"]
    result["inputs"] = {str(path): sha256(path.read_bytes()).hexdigest() for path in inputs}
    report = json.dumps(result, indent=2)+"\n"
    if sys.argv[1:] == ["--write"]:
        (HERE/"records.json").write_text(report, encoding="utf-8")
    check(report == (HERE/"records.json").read_text(encoding="utf-8"), "committed record")
    print("RE-010 #3924 Linux x86-64 node #115", SHA)
    print("VA length ET_REL_equal fixed_equal LLD_equal placed_equal RELA FDE LSDA")
    for row in result["functions"].values():
        f = row["frame"]
        size = len(row["raw"])//2
        print(hex(row["pc"]), size, row["raw_equal"], row["fixed"], row["linked_equal"], size,
              len(row["fields"]), len(f["frame"])//2, len(f["exception"] or "")//2)
    print("Two builds agree. Seven complete FDEs. Both Locations and both vtable slots agree.")
    print("Three selectors, six lookup calls, nine matching panic sequences, twelve calls to 0x44e0810.")
    print("Original model has the same drop body, 96-byte size, 8-byte alignment, two 262-byte lookups.")
    print("Controls passed for shifted starts, all single-byte flips, swapped locations and wrong tags.")


if __name__ == "__main__":
    main()
