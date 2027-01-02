"""Run at repository root. Only the source-built Rust probe is executed."""
import hashlib
from io import BytesIO
from pathlib import Path
import subprocess
import capstone
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
target = Path("artifacts/node/115/hl-node")
with target.open("rb") as f:
    sha = hashlib.file_digest(f, "sha256").hexdigest()
    assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("RE-005 #3907 #115", sha, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    elf = ELFFile(f)
    text = elf.get_section_by_name(".text")
    eh = elf.get_section_by_name(".eh_frame")
    frames = CallFrameInfo(BytesIO(eh.data()), eh.data_size, eh["sh_addr"],
                           elf.get_dwarf_info().structs, for_eh_frame=True)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    code = {}
    for start, size, entry in [
        (0x5aaa460, 456, 0xfc5cdc), (0x26e5710, 456, 0xd45d3c),
        (0x58251a0, 578, 0x137f01c), (0x232cd90, 578, 0x10f9360),
        (0x4de6210, 599, 0x12fb350),
    ]:
        h = frames._parse_entry_at(entry - eh["sh_addr"]).header
        assert (h["initial_location"], h["address_range"]) == (start, size)
        f.seek(text["sh_offset"] + start - text["sh_addr"])
        body = f.read(size)
        ins = {i.address: i for i in md.disasm(body, start)}
        assert sum(i.size for i in ins.values()) == size
        for i in ins.values():
            if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type == capstone.CS_OP_IMM:
                if start <= i.operands[0].imm < start + size:
                    assert i.operands[0].imm in ins
        code.update(ins)
        print("FDE", hex(entry), hex(start), size, hashlib.sha256(body).hexdigest())


def check(pc, expected):
    if isinstance(pc, bool):
        raise ValueError("check pc must be int, not bool")
    i = code[pc]
    actual = i.mnemonic + " " + i.op_str
    print(hex(pc), i.bytes.hex(), actual)
    assert actual == expected, expected
    return i


lea = check(0x4de621e, "lea rdx, [rip + 0xcc423b]")
assert lea.address + lea.size + lea.disp == 0x5aaa460
check(0x4de6225, "lea rdi, [rsp + 0x10]")
check(0x4de622a, "call 0x58251a0")
check(0x58251ae, "mov r14, rdx")
for base in (0x5aaa460, 0x26e5710):
    delta = base - 0x5aaa460
    check(base + 13, "mov rbx, rdi")
    check(0x5aaa56d + delta, "movzx ebp, byte ptr [rdi + 4]")
    check(0x5aaa571 + delta, "add rdi, 5")
    check(0x5aaa575 + delta, "add rsi, -5")
    check(0x5aaa579 + delta, "mov qword ptr [r14 + 0x10], rdi")
    check(0x5aaa57d + delta, "mov qword ptr [r14 + 0x18], rsi")
    threshold = check(0x5aaa581 + delta, "cmp bpl, 1").operands[1].imm
    check(0x5aaa585 + delta, f"ja {0x5aaa5bb + delta:#x}")
    check(0x5aaa5bb + delta, "mov cl, 8")
    check(0x5aaa5bd + delta, f"jmp {0x5aaa5f3 + delta:#x}")
    check(0x5aaa5f3 + delta, "mov byte ptr [rbx + 1], bpl")
    check(0x5aaa618 + delta, "mov byte ptr [rbx], cl")
check(0x5aaa58f, "call 0x5821340")
for delta in (0, 0x232cd90 - 0x58251a0):
    check(0x58252c4 + delta, "lea rdi, [rsp + 0x20]")
    check(0x58252cc + delta, "call r14")
    check(0x58252cf + delta, "movzx eax, byte ptr [rsp + 0x20]")
    check(0x58252d4 + delta, "cmp al, 0x12")
    check(0x58252d6 + delta, f"jne {0x582533d + delta:#x}")
    check(0x582533d + delta, "movups xmm0, xmmword ptr [rsp + 0x21]")
    check(0x582534c + delta, "movaps xmmword ptr [rsp + 0x40], xmm0")
    check(0x582535f + delta, "movaps xmm0, xmmword ptr [rsp + 0x40]")
    check(0x5825364 + delta, "movups xmmword ptr [rbx + 1], xmm0")
    check(0x5825368 + delta, "mov byte ptr [rbx], al")
check(0x4de621b, "mov rbx, rdi")
check(0x4de622f, "movzx eax, byte ptr [rsp + 0x10]")
check(0x4de6234, "cmp al, 0x12")
check(0x4de6236, "jne 0x4de62b2")
check(0x4de62b2, "mov ecx, dword ptr [rsp + 0x11]")
check(0x4de62bd, "mov dword ptr [rbx + 9], ecx")
check(0x4de62d2, "mov byte ptr [rbx + 8], al")

build = Path("work/s03/build")
subprocess.run(["cargo", "+1.95.0", "build", "--bins", "--examples", "--locked", "--offline", "-j2",
                "--manifest-path", "src/node115-gossip-address-vector/Cargo.toml",
                "--target-dir", build], check=True)
cases = [f"1\t0\t32\t010001020304{x:02x}07\n" for x in range(256)]
for detail in (False, True):
    exe = "examples/bool_detail" if detail else "address-vector-probe"
    data = "".join(case.split("\t")[-1] if detail else case for case in cases)
    rows = subprocess.check_output([build / "debug" / exe], input=data, text=True).splitlines()
    assert len(rows) == 256
    for x, row in enumerate(rows):
        if x <= threshold:
            expected = f"ok:01020304:{x}:7|8|21"
            if detail:
                flag = str(bool(x)).lower()
                expected = f"Ok([Record {{ fixed: 67305985, value: 7, flag: {flag} }}])|8|21"
        else:
            expected = (f"bool:{x}" if detail else "bool") + "|7|13"
        assert row == expected, (x, row, expected)
        if x in (0, 1, 2, 255):
            print(exe, data.splitlines()[x], row)
    print("distinct rejected outputs", len(set(rows[threshold+1:])))
