"""Static #115 caller checks. Run from the repository root without -O."""
import hashlib
import io
import platform
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("checks require assertions")

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
CRATE = Path("src/node115-stable-record-insertion")
PACKET = Path(__file__).resolve().parent


def body(elf, frames, offset, start, end):
    fde = frames._parse_entry_at(offset - elf.get_section_by_name(".eh_frame")["sh_addr"])
    if not ((fde["initial_location"], fde["address_range"]) == (start, end - start)):
        raise AssertionError()
    pos, = elf.address_offsets(start, end - start)
    elf.stream.seek(pos)
    raw = elf.stream.read(end - start)
    ins = {i.address: i for i in MD.disasm(raw, start)}
    if not (sum(i.size for i in ins.values()) == end - start):
        raise AssertionError()
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            if not (i.operands[0].imm in ins):
                raise AssertionError()
    print(f"FDE {offset:#x} [{start:#x},{end:#x}) file={pos:#x} insns={len(ins)}",
          hashlib.sha256(raw).hexdigest())
    return ins


def lanes(code, lo, hi, bases):
    # Recover transfer pairs in store order. Both halves must be loaded
    # before either store because the first source overlaps its destination.
    pending = {}
    pairs = []
    for addr, i in code.items():
        if not lo <= addr < hi or i.mnemonic not in ("movups", "movupd"):
            continue
        dst, src = i.operands
        if not (src.size == dst.size == 16):
            raise AssertionError()
        if src.type == cs.CS_OP_MEM:
            if not (dst.reg not in pending):
                raise AssertionError()
            pending[dst.reg] = bases[i.reg_name(src.mem.base)] + src.mem.disp
        else:
            if not (dst.type == cs.CS_OP_MEM):
                raise AssertionError()
            if not (len(pending) == 2 - len(pairs) % 2):
                raise AssertionError()
            pairs.append((pending.pop(src.reg), bases[i.reg_name(dst.mem.base)] + dst.mem.disp))
    if not (not pending):
        raise AssertionError()
    return pairs


def mapping(code):
    bulk = lanes(code, 0x23fe7c0, 0x23fe809, {
        "rsi": code[0x23fe7af].operands[1].mem.disp,
        "rdi": code[0x23fe7b3].operands[1].mem.disp,
    })
    tail = lanes(code, 0x23fe840, 0x23fe854, {
        "rdx": code[0x23fe829].operands[1].mem.disp, "rax": 0,
    })
    for count, pairs in [(4, bulk), (1, tail)]:
        expected = [(40*j + 8 + k, 32*j + k) for j in range(count) for k in (16, 0)]
        if pairs != expected:
            raise ValueError(f"bad {count}-row transfer {pairs}")
    return bulk, tail


def target(elf):
    sec = elf.get_section_by_name(".eh_frame")
    frames = CallFrameInfo(io.BytesIO(sec.data()), sec.data_size, sec["sh_addr"],
                           DWARFStructs(True, 32, 8), True)
    code = body(elf, frames, 0x11086a4, 0x23fdb60, 0x23fea14)
    leaf = body(elf, frames, 0xd43644, 0x26cf370, 0x26cf42f)
    body(elf, frames, 0x130f1a8, 0x4f38640, 0x4f38747)
    if not (len(code) == 839 and len(leaf) == 47):
        raise AssertionError()
    if not ([i.address for i in code.values() if i.mnemonic == "call"
            and i.op_str == "0x26cf370"] == [0x23fe91f]):
        raise AssertionError()
    indirect = code[0x23fe99e]
    slot = indirect.address + indirect.size + indirect.operands[0].mem.disp
    if not (slot == 0x64e5b30):
        raise AssertionError()
    rela = next(r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_offset"] == slot)
    if not ((rela["r_info"], rela["r_addend"]) == (8, 0x4f38640)):
        raise AssertionError()
    print(f"large path RELATIVE {slot:#x} -> {rela['r_addend']:#x}")
    for lo, hi in [(0x23fde6b, 0x23fdea1), (0x23fe754, 0x23fe861),
                   (0x23fe905, 0x23fe92e), (0x23fe993, 0x23fe9a9),
                   (0x26cf370, 0x26cf383), (0x26cf3c7, 0x26cf3d0),
                   (0x26cf41b, 0x26cf425)]:
        for addr, i in (leaf if lo in leaf else code).items():
            if lo <= addr < hi:
                print(f"{addr:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    for addr, expected in {
        0x23fe76b: "cmp rbx, 2", 0x23fe76f: "jae 0x23fe905",
        0x23fe905: "cmp rbx, 0x15", 0x23fe909: "jae 0x23fe993",
        0x23fe917: "mov edx, 1", 0x23fe91c: "mov rsi, rbx",
        0x23fe929: "jmp 0x23fe775", 0x23fe9a4: "jmp 0x23fe924",
        0x23fe78a: "je 0x23fe861", 0x23fe792: "and ecx, 3",
        0x23fe795: "cmp rbx, 4", 0x23fe799: "jae 0x23fe7a2",
        0x23fe79d: "jmp 0x23fe81e", 0x23fe809: "add rsi, 0xa0",
        0x23fe810: "sub rdi, -0x80", 0x23fe817: "jne 0x23fe7c0",
        0x23fe81c: "je 0x23fe861", 0x23fe854: "add rax, 0x20",
        0x23fe858: "add rsi, 0x28", 0x23fe85f: "jne 0x23fe840",
        0x26cf3ce: "jae 0x26cf3ba", 0x26cf423: "jb 0x26cf3f0",
    }.items():
        i = code.get(addr) or leaf[addr]
        if not (f"{i.mnemonic} {i.op_str}" == expected):
            raise AssertionError()
    pairs = mapping(code)
    addr = 0x23fe7d3
    damaged = bytearray(code[addr].bytes)
    if not (damaged[-1] == 0x38):
        raise AssertionError()
    damaged[-1] = 0x30
    bad, = MD.disasm(bytes(damaged), addr)
    try:
        mapping({**code, addr: bad})
    except ValueError as error:
        print("REJECT 23fe7d3 displacement 38->30", error)
    else:
        raise AssertionError("accepted corrupt vector load")
    return pairs, code[0x23fe905].operands[1].imm


def compare(pairs, cutoff):
    bulk, tail = pairs
    inputs, outputs = bytearray(), bytearray()
    for n in range(cutoff + 1):
        for seed in range(16):
            keys = [0, 1, 256, 2**63, 2**64-1]
            rows = [keys[(seed + j*(seed+1)) % 5].to_bytes(8, "little")
                    + bytes((j*37 + k + seed) % 256 for k in range(32)) for j in range(n)]
            inputs.extend(bytes([n]) + b"".join(rows))
            if n >= cutoff:
                outputs.extend(b"\xff" + b"".join(rows))
                continue
            rows.sort(key=lambda row: int.from_bytes(row[:8], "little"))
            buf = bytearray(b"".join(rows))
            for base in range(0, n, 4):
                transfers = bulk if base+4 <= n else [
                    (s+40*j, d+32*j) for j in range(n-base) for s, d in tail]
                for a in range(0, len(transfers), 2):
                    saved = [(32*base+d, buf[40*base+s:40*base+s+16])
                             for s, d in transfers[a:a+2]]
                    for dest, data in saved:
                        buf[dest:dest+16] = data
            outputs.extend(bytes([n]) + buf)
    rust = ["rustc", "+1.95.0", "--edition=2024", "-O"]
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        lib = Path(tmp) / "libinsertion.rlib"
        exe = Path(tmp) / "check"
        subprocess.run(rust + ["--crate-type=rlib", "--crate-name=insertion",
                               CRATE / "src/lib.rs", "-o", lib], check=True)
        subprocess.run(rust + [PACKET / "check.rs", "--extern", f"insertion={lib}",
                               "-o", exe], check=True)
        actual = subprocess.check_output([exe], input=inputs)
        if not (actual == outputs):
            raise AssertionError()
    print("352 cases including 16 declined; length/status + full storage equal",
          len(actual), hashlib.sha256(actual).hexdigest())


print("RE-001 #3906 python3 research/work-items/RE-001-node115-part-foundation-25-proof/verify.py")
print(platform.python_version(), cs.__version__, elftools.__version__,
      subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
with open("artifacts/node/115/hl-node", "rb") as stream:
    if not (hashlib.file_digest(stream, "sha256").hexdigest() == SHA):
        raise AssertionError()
    print("node #115", SHA)
    stream.seek(0)
    compare(*target(ELFFile(stream)))
