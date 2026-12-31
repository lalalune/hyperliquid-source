"""RE-010 #3924. Static length-error data flow and a rejected Rust build."""
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x86

BASE = HERE.parent / "RE-010-node115-dispatch-low-group-router"
LIB = HERE.parent / "RE-010-node115-dispatch-low-asset-scopes/lib"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUST = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes"]
DEC = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
DEC.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def build(dex):
    src = (BASE / "main.rs").read_text()
    src = src[:src.index("#[global_allocator]")] + src[src.index("#[repr(C)]"):]
    src = src[:src.index("fn liquidate(")] + (HERE / "liquidate.rs").read_text() + src[src.index("mod vault_modify"):]
    src = src.replace("../../../src/", str(ROOT / "src") + "/").replace("0x7c0", hex(dex))
    src = re.sub(r"L1Err::TooMany\(std::ptr::from_ref\([^)]*\).cast\(\)\)", "L1Err::TooMany", src)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as temp:
        td = Path(temp)
        (td / "main.rs").write_text(src)
        (td / "err.rs").write_text((LIB / "err.rs").read_text().replace("TooMany(*const ())", "TooMany"))
        (td / "lib.rs").write_text((LIB / "lib.rs").read_text().replace("../../", str(LIB) + "/../../"))
        subprocess.run(RUST + ["--crate-type=rlib", "--crate-name=classifier", "-Ccodegen-units=256",
                               "lib.rs"], cwd=td, check=True)
        subprocess.run(RUST + ["-Ccodegen-units=16", "-Clto=thin", "--crate-type=bin", "--crate-name=groups",
                               "--emit=obj", "--extern", "classifier=libclassifier.rlib", "main.rs"], cwd=td, check=True)
        found = []
        for path in td.glob("groups*.o"):
            with path.open("rb") as handle:
                elf = ELFFile(handle)
                for sym in elf.get_section_by_name(".symtab").iter_symbols():
                    if not sym.name.startswith("_ZN6groups9liquidate17h") or sym["st_shndx"] == "SHN_UNDEF":
                        continue
                    sec = elf.get_section(sym["st_shndx"])
                    require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0 and
                            sym["st_size"] == sec.data_size and sec.name == ".text." + sym.name, "extent")
                    rel = elf.get_section_by_name(".rela" + sec.name)
                    syms = elf.get_section(rel["sh_link"])
                    fields = []
                    for r in rel.iter_relocations():
                        label = syms.get_symbol(r["r_info_sym"])
                        name = label.name or elf.get_section(label["st_shndx"]).name
                        require(r["r_info_type"] in (2, 4, 9), "relocation width")
                        fields.append([r["r_offset"], r["r_info_type"], r["r_addend"], name])
                    found.append((sec.data(), fields))
        result, = found
        return result


def decode(blob):
    ins = {i.address: i for i in DEC.disasm(blob, 0)}
    require(sum(i.size for i in ins.values()) == len(blob), "decode")
    return ins


def definitions(ins):
    pred = defaultdict(set)
    for at, i in ins.items():
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == cs.x86.X86_OP_IMM, "indirect jump")
            pred[i.operands[0].imm].add(at)
        if i.mnemonic not in ("jmp", "ret", "ud2"):
            pred[at + i.size].add(at)
    todo = [0x6be]
    visited, found = set(), set()
    while todo:
        at = todo.pop()
        if at in visited:
            continue
        visited.add(at)
        require(pred[at], "missing definition")
        for p in pred[at]:
            i = ins[p]
            require(i.mnemonic != "call", "call clobber")
            if any(i.reg_name(x) in ("rax", "eax", "ax", "al", "ah") for x in i.regs_access()[1]):
                found.add(p)
            else:
                todo.append(p)
    return found, len(visited)


def analyze(image, start, dex, router):
    def body(addr, n):
        require(image.exact_fde(addr) == (addr, addr + n), "FDE")
        offset = image.offset(addr)
        return image.blob[offset:offset+n]

    call = decode(body(router, 407))[0x95]
    require(call.mnemonic == "call" and call.bytes[0] == 0xe8 and
            router + call.operands[0].imm == start, "router edge")
    target = body(start, 1829)
    ins = decode(target)
    points = {0x180: f"lea rax, [rdx + {dex:#x}]", 0x3a7: "mov r12, qword ptr [r8 + 0x10]",
              0x3ab: "cmp r12, 0x2711", 0x3b2: "jae 0x6b8", 0x3d5: "mov qword ptr [rsp + 0x28], r8",
              0x5f0: "mov rax, qword ptr [rsp + 0x28]", 0x6b8: "mov word ptr [r14], 0x158",
              0x6be: "mov qword ptr [r14 + 8], rax"}
    for pos, expected in points.items():
        require(ins[pos].mnemonic + " " + ins[pos].op_str == expected, "guard or store")
    require([n >= ins[0x3ab].operands[1].imm for n in (9999, 10000, 10001)] == [False, False, True],
            "threshold")
    writes = [a for a, i in ins.items() for op in i.operands if op.type == cs.x86.X86_OP_MEM
              and op.access & cs.CS_AC_WRITE and op.mem.base == cs.x86.X86_REG_RSP
              and op.mem.disp <= 0x2f and op.mem.disp + op.size > 0x28]
    require(writes == [0x3d5], "direct stack slot writes")
    defs, count = definitions(ins)
    require(defs == {0x180, 0x5f0}, "RAX provenance")
    bad = bytearray(target)
    bad[0x5f1] = 0x89
    require(definitions(decode(bad))[0] != defs, "load changed to store")
    source, fields = build(dex)
    require((source, fields) == build(dex), "rebuild drift")
    mask = {p for off, *_ in fields for p in range(off, off + 4)}
    require(len(source) == len(target) and len(mask) == 4 * len(fields) and max(mask) < len(source),
            "unaligned diagnostic")
    diff = [i for i, pair in enumerate(zip(source, target)) if pair[0] != pair[1]]
    outside = [i for i in diff if i not in mask]
    require(outside and outside[0] == 13, "negative comparison changed")
    print(hex(start), len(ins), "instructions", count, "visited", len(source), "bytes",
          len(diff), "raw differences", len(outside), "outside object fields")
    return dict(start=start, caller=router+0x95, dex=dex, target=target.hex(), source=source.hex(),
                target_sha256=digest(target), source_sha256=digest(source), fields=fields,
                instructions={hex(p): [ins[p].bytes.hex(), v] for p, v in points.items()},
                rax_defs=sorted(defs), raw_differences=len(diff), outside_differences=len(outside))


if __name__ == "__main__":
    image = x86.load_image()
    require(digest(image.blob) == SHA, "digest")
    print("RE-010 #3924", SHA, cs.__version__)
    rows = [analyze(image, *args) for args in [(0x523f7f0, 0x7c0, 0x4d90ba0),
                                              (0x523ff20, 0x1330, 0x4d90d40)]]
    result = json.dumps(dict(target_sha256=SHA, attempts=rows), indent=2, sort_keys=True) + "\n"
    output = HERE / "attempts.json"
    if sys.argv[1:] == ["--write"]:
        output.write_text(result)
    require(result == output.read_text(), "record drift")
