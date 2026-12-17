"""Run from repository root. Only the independently built Rust probe runs."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x2962aa0, 0x296754d
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def require(ok, fact):
    if not ok:
        raise ValueError(fact)


def target():
    with open("artifacts/node/115/hl-node", "rb") as f:
        require(sha256(f.read()).hexdigest() == DIGEST, "target digest")
        elf = ELFFile(f)
        dwarf = elf.get_dwarf_info(relocate_dwarf_sections=False)
        sec = dwarf.eh_frame_sec
        frames = CallFrameInfo(sec.stream, sec.size, sec.address, dwarf.structs,
                               for_eh_frame=True)
        fde = frames._parse_entry_at(0x115cfa0 - sec.address)
        require((fde["initial_location"], fde["address_range"]) ==
                (START, END - START), "FDE")
        text = elf.get_section_by_name(".text")
        off = START - text["sh_addr"]
        require(0 <= off <= text["sh_size"] - (END - START), "text bounds")
        f.seek(text["sh_offset"] + off)
        return f.read(END - START)


def decode(body):
    ins = {}
    for lo, hi in [(0x29651f0, 0x29651fe), (0x296532d, 0x2965593),
                   (0x2965718, 0x296576e), (0x2966ddf, 0x2966df8)]:
        pc = lo
        for i in MD.disasm(body[lo-START:hi-START], lo):
            ins[i.address] = i
            pc += i.size
        require(pc == hi, hex(pc))
    return ins


def check(ins, verbose=False):
    facts = {
        0x29651f8: "jne 0x296532d",
        0x296532d: "mov edx, 0x90",
        0x2965332: "lea rdi, [rsp + 0x210]",
        0x296533a: "lea rsi, [rsp + 0x760]",
        0x2965350: "mov rbx, qword ptr [rsp + 0x260]",
        0x2965375: "mov rax, qword ptr [rsp + 0x278]",
        0x296537d: "mov qword ptr [rsp + 0x758], rax",
        0x2965388: "movzx r12d, byte ptr [rsp + 0x280]",
        0x2965405: "jae 0x2965718",
        0x2965718: "cmp r12d, 0x36",
        0x2965738: "je 0x2966c07",
        0x2965763: "jne 0x2965451",
        0x2965769: "jmp 0x2965483",
        0x296544f: "je 0x2965483",
        0x2965483: "cmp r12d, 0x15",
        0x2965487: "ja 0x2965566",
        0x296548d: "mov eax, 0x3f001e",
        0x2965492: "bt eax, r12d",
        0x2965496: "jae 0x2965566",
        0x296549c: "add rbx, qword ptr [r9 + 0x188]",
        0x29654a3: "jb 0x2966deb",
        0x29654a9: "mov qword ptr [r9 + 0x188], rbx",
        0x29654c3: "je 0x2965504",
        0x29654ff: "mov r9, qword ptr [rsp + 0x10]",
        0x2965504: "cmp r12b, 5",
        0x2965508: "jae 0x2965566",
        0x296553a: "mov qword ptr [r9 + 0x190], rax",
        0x2965541: "mov qword ptr [r9 + 0x198], rsi",
        0x2965548: "mov rax, qword ptr [rsp + 0x758]",
        0x2965550: "add rax, qword ptr [r9 + 0x1a0]",
        0x2965557: "jo 0x2966ddf",
        0x296555d: "mov qword ptr [r9 + 0x1a0], rax",
        0x2965564: "jmp 0x2965593",
        0x296558c: "mov qword ptr [r9 + 0x190], rax",
        0x2966deb: "mov rdi, qword ptr [rsp + 0x48]",
    }
    for pc, expected in facts.items():
        i = ins[pc]
        require(f"{i.mnemonic} {i.op_str}" == expected, hex(pc))
    if verbose:
        for pc in sorted(ins):
            if pc in facts or pc in (0x2965342, 0x29654f5, 0x2966ddf, 0x2966df0):
                i = ins[pc]
                print(f"{pc:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}")


def oracle(ins, status, gas, refund, delta):
    # CF from a 65-bit sum and OF from sign bits of source and wrapped result.
    sign = 1 << 63
    mask = 2 * sign - 1
    imm = lambda pc: ins[pc].operands[1].imm
    old = (gas, 99, 5, refund)
    if status == imm(0x2965718):
        return "Err(SpecialStatus54)", old
    if status > imm(0x2965483) or not (imm(0x296548d) >> status & 1):
        return "Ok(())", (gas, 8 - 3, 5, refund)
    total = gas + 1
    if total >> 64:
        return "Err(GasOverflow)", old
    if status >= imm(0x2965504):
        return "Ok(())", (total, 8 - 3, 5, refund)
    r = (refund + delta) & mask
    if (r ^ refund) & (r ^ delta) & sign:
        return "Err(RefundOverflow)", (total, 8, 5 - 3, refund)
    return "Ok(())", (total, 8, 5 - 3, (r ^ sign) - sign)


def compare(ins):
    rust = ["rustc", "+1.95.0", "--edition=2021", "-O"]
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        lib = Path(tmp) / "libnode115_child_reserve_fold.rlib"
        exe = Path(tmp) / "probe"
        subprocess.run(rust + ["--crate-type=rlib", "--crate-name=node115_child_reserve_fold",
                               "src/node115-child-reserve-fold/lib.rs", "-o", lib], check=True)
        subprocess.run(rust + [PACKET / "probe.rs", "--extern",
                               f"node115_child_reserve_fold={lib}", "-o", exe], check=True)
        rows = subprocess.check_output([exe], text=True).splitlines()
    counts = Counter()
    seen = set()
    for row in rows:
        *inputs, result, gas, u, s, refund = row.split()
        key = tuple(map(int, inputs))
        seen.add(key)
        actual = result, tuple(map(int, (gas, u, s, refund)))
        require(actual == oracle(ins, *key), row)
        counts[result] += 1
    require(len(rows) == len(seen) == 3840, "case count")
    print("Rust vs static projection", len(rows), dict(counts), "mismatches=0")


if __name__ == "__main__":
    body = target()
    print("RE-011 #3918 #115", DIGEST, "FDE", hex(START), hex(END), len(body))
    print("capstone", cs.__version__, "pyelftools", elftools.__version__,
          subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    ins = decode(body)
    check(ins, True)
    for pc, offset, changed in [(0x29654a3, 1, 0x80), (0x2965557, 1, 0x82),
                                (0x296555d, 3, 0x98)]:
        bad = bytearray(body)
        bad[pc - START + offset] = changed
        mutated = decode(bad)
        try:
            check(mutated)
        except ValueError as err:
            require(str(err) == hex(pc), "unexpected rejection")
            print("rejected", hex(pc), mutated[pc].mnemonic, mutated[pc].op_str)
        else:
            raise ValueError("accepted corrupt instruction")
    compare(ins)
