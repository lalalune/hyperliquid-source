"""Replay the full unmasked #115 truncate comparison from repository root."""
import hashlib
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import node115_five_significant_digits as binding  # noqa: E402

SOURCE = ROOT / "src/node115-five-significant-digits/lib.rs"
RUST = ["rustc", "+1.95.0", "--edition=2021", "-O"]


def check(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build(folder):
    obj = folder / "leaf.o"
    subprocess.run(RUST + ["--crate-name=node115_five_significant_digits",
                           "--crate-type=lib", "--emit=obj", SOURCE, "-o", obj], check=True)
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        check(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL", "object")
        sym, = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                if s["st_info"]["type"] == "STT_FUNC" and "8truncate" in s.name]
        idx = sym["st_shndx"]
        section = elf.get_section(idx)
        check(section["sh_flags"] & 4 and sym["st_value"] == 0
              and sym["st_size"] == section.data_size, "symbol extent")
        for rel in elf.iter_sections():
            if isinstance(rel, RelocationSection) and rel["sh_info"] == idx:
                check(rel.num_relocations() == 0, "relocated truncate")
        print(sym.name, "relocations=0")
        return section.data()


def compare(raw, compiled):
    check(len(raw) == len(compiled) == 381, "extent mismatch")
    for offset, (a, b) in enumerate(zip(raw, compiled)):
        check(a == b, f"byte mismatch +{offset:#x} {a:02x} != {b:02x}")


def show(ins):
    print(f"{ins.address:x} {ins.bytes.hex():20} {ins.mnemonic} {ins.op_str}".rstrip())


def inspect(data, raw):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    body = {i.address: i for i in md.disasm(raw, binding.START)}
    check(len(body) == 79 and sum(i.size for i in body.values()) == len(raw), "decode")
    seen, pending = set(), [binding.START]
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        ins = body[pc]
        check(not ins.group(capstone.CS_GRP_CALL), "unexpected call")
        if ins.group(capstone.CS_GRP_JUMP):
            check(ins.operands[0].type == capstone.CS_OP_IMM, "indirect jump")
            pending.append(ins.operands[0].imm)
        if ins.mnemonic not in ("jmp", "ret"):
            pending.append(pc + ins.size)
    check(seen == set(body), "unreached instruction")
    print("CFG", len(seen), "instructions")
    for ins in body.values():
        show(ins)
    for site, lo, hi, fde, _ in binding.CALLERS:
        print(f"caller FDE {fde:#x} [{lo:#x},{hi:#x})")
        code = list(md.disasm(data[lo-4096:hi-4096], lo))
        call, = [i for i in code if i.address == site]
        check(call.mnemonic == "call" and call.operands[0].imm == binding.START, "xref")
        pos = code.index(call)
        for ins in code[pos-1:pos+2]:
            show(ins)


def boundaries(folder, rows):
    points = {0, 1, 2**64 - 1}
    for cut in [2**32] + [10**k for k in range(5, 20)]:
        points.update((cut-1, cut, cut+1))
    driver = folder / "boundaries.rs"
    with driver.open("w") as out:
        print(f'#[path = "{SOURCE}"] mod digits;', file=out)
        print("fn main() {", file=out)
        for x in sorted(points):
            y, _, _, scale, _ = binding.run(rows, x)
            print(f"assert_eq!(digits::scale({x}), {scale});", file=out)
            print(f"assert_eq!(digits::truncate({x}), {y});", file=out)
        print("}", file=out)
    exe = folder / "boundaries"
    subprocess.run(RUST + ["-Aunused-attributes", driver, "-o", exe], check=True)
    subprocess.run([exe], check=True)
    print(len(points), "Rust scale/truncate pairs agree with decoded target")


def main():
    data = binding.TARGET.read_bytes()
    record = binding.checked_records(data)
    leaf = record["function"]
    raw = bytes.fromhex(leaf["body_hex"])
    print("node", digest(data), "lib.rs", digest(SOURCE.read_bytes()))
    print("FDE", hex(leaf["frame"]["fde_va"]), hex(leaf["start"]), hex(leaf["end"]))
    inspect(data, raw)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        folder = Path(tmp)
        compiled = build(folder)
        compare(raw, compiled)
        print("exact", len(compiled), digest(compiled), "mask=none")
        corrupt = bytearray(compiled)
        corrupt[11] ^= 1  # cmp rdi,100000 -> cmp rdi,100001
        try:
            compare(raw, corrupt)
        except ValueError as error:
            print("rejected", error)
        else:
            raise ValueError("accepted corrupt comparison immediate")
        boundaries(folder, leaf["instructions"])


if __name__ == "__main__":
    main()
