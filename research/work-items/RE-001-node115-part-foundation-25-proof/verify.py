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

EXPECTED_OFFLINE_TXT_EXACT = ['RE-001 #3906 python3 research/work-items/RE-001-node115-part-foundation-25-proof/verify.py', '3.12.3 5.0.7 0.32 rustc 1.95.0 (59807616e 2026-04-14)', 'node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'FDE 0x11086a4 [0x23fdb60,0x23fea14) file=0x23fcb60 insns=839 62aed9b5e67ded3fd7f9743acc9fd3f7cf96e1852180752531ab53438508e425', 'FDE 0xd43644 [0x26cf370,0x26cf42f) file=0x26ce370 insns=47 ea15bcdcf54fee271b20f8bfb7246bed1d6ea8c1c651c18b8ac70a7ee48081df', 'FDE 0x130f1a8 [0x4f38640,0x4f38747) file=0x4f37640 insns=74 0881a4c859be1b1f65a484d479ffa4b7169cc064a9d9a6b6652b15ab6f68200f', 'large path RELATIVE 0x64e5b30 -> 0x4f38640', '23fde6b 488b442430 mov rax, qword ptr [rsp + 0x30]', '23fde70 488d0c9b lea rcx, [rbx + rbx*4]', '23fde74 4c893cc8 mov qword ptr [rax + rcx*8], r15', '23fde78 488b9424e8000000 mov rdx, qword ptr [rsp + 0xe8]', '23fde80 488954c808 mov qword ptr [rax + rcx*8 + 8], rdx', '23fde85 660f28442460 movapd xmm0, xmmword ptr [rsp + 0x60]', '23fde8b 660f1144c810 movupd xmmword ptr [rax + rcx*8 + 0x10], xmm0', '23fde91 8b542470 mov edx, dword ptr [rsp + 0x70]', '23fde95 8954c820 mov dword ptr [rax + rcx*8 + 0x20], edx', '23fde99 48ffc3 inc rbx', '23fde9c 48895c2438 mov qword ptr [rsp + 0x38], rbx', '23fe754 488b7c2430 mov rdi, qword ptr [rsp + 0x30]', '23fe759 488b5c2438 mov rbx, qword ptr [rsp + 0x38]', '23fe75e 488d442407 lea rax, [rsp + 7]', '23fe763 48898424f0000000 mov qword ptr [rsp + 0xf0], rax', '23fe76b 4883fb02 cmp rbx, 2', '23fe76f 0f8390010000 jae 0x23fe905', '23fe775 488b442428 mov rax, qword ptr [rsp + 0x28]', '23fe77a 4c8b6c2430 mov r13, qword ptr [rsp + 0x30]', '23fe77f 48c1e003 shl rax, 3', '23fe783 4c8d2480 lea r12, [rax + rax*4]', '23fe787 4885db test rbx, rbx', '23fe78a 0f84d1000000 je 0x23fe861', '23fe790 89d9 mov ecx, ebx', '23fe792 83e103 and ecx, 3', '23fe795 4883fb04 cmp rbx, 4', '23fe799 7307 jae 0x23fe7a2', '23fe79b 31c0 xor eax, eax', '23fe79d e97c000000 jmp 0x23fe81e', '23fe7a2 48bafcffffffffffff03 movabs rdx, 0x3fffffffffffffc', '23fe7ac 4821da and rdx, rbx', '23fe7af 498d7508 lea rsi, [r13 + 8]', '23fe7b3 498d7d60 lea rdi, [r13 + 0x60]', '23fe7b7 31c0 xor eax, eax', '23fe7b9 0f1f8000000000 nop dword ptr [rax]', '23fe7c0 0f1006 movups xmm0, xmmword ptr [rsi]', '23fe7c3 0f104e10 movups xmm1, xmmword ptr [rsi + 0x10]', '23fe7c7 0f114fb0 movups xmmword ptr [rdi - 0x50], xmm1', '23fe7cb 0f1147a0 movups xmmword ptr [rdi - 0x60], xmm0', '23fe7cf 0f104628 movups xmm0, xmmword ptr [rsi + 0x28]', '23fe7d3 0f104e38 movups xmm1, xmmword ptr [rsi + 0x38]', '23fe7d7 0f114fd0 movups xmmword ptr [rdi - 0x30], xmm1', '23fe7db 0f1147c0 movups xmmword ptr [rdi - 0x40], xmm0', '23fe7df 0f104650 movups xmm0, xmmword ptr [rsi + 0x50]', '23fe7e3 0f104e60 movups xmm1, xmmword ptr [rsi + 0x60]', '23fe7e7 0f114ff0 movups xmmword ptr [rdi - 0x10], xmm1', '23fe7eb 0f1147e0 movups xmmword ptr [rdi - 0x20], xmm0', '23fe7ef 4883c004 add rax, 4', '23fe7f3 660f104678 movupd xmm0, xmmword ptr [rsi + 0x78]', '23fe7f8 660f108e88000000 movupd xmm1, xmmword ptr [rsi + 0x88]', '23fe800 660f114f10 movupd xmmword ptr [rdi + 0x10], xmm1', '23fe805 660f1107 movupd xmmword ptr [rdi], xmm0', '23fe809 4881c6a0000000 add rsi, 0xa0', '23fe810 4883ef80 sub rdi, -0x80', '23fe814 4839c2 cmp rdx, rax', '23fe817 75a7 jne 0x23fe7c0', '23fe819 4885c9 test rcx, rcx', '23fe81c 7443 je 0x23fe861', '23fe81e 488d1480 lea rdx, [rax + rax*4]', '23fe822 48c1e005 shl rax, 5', '23fe826 4c01e8 add rax, r13', '23fe829 488d14d508000000 lea rdx, [rdx*8 + 8]', '23fe831 4c01ea add rdx, r13', '23fe834 c1e103 shl ecx, 3', '23fe837 488d0c89 lea rcx, [rcx + rcx*4]', '23fe83b 31f6 xor esi, esi', '23fe83d 0f1f00 nop dword ptr [rax]', '23fe840 660f100432 movupd xmm0, xmmword ptr [rdx + rsi]', '23fe845 660f104c3210 movupd xmm1, xmmword ptr [rdx + rsi + 0x10]', '23fe84b 660f114810 movupd xmmword ptr [rax + 0x10], xmm1', '23fe850 660f1100 movupd xmmword ptr [rax], xmm0', '23fe854 4883c020 add rax, 0x20', '23fe858 4883c628 add rsi, 0x28', '23fe85c 4839f1 cmp rcx, rsi', '23fe85f 75df jne 0x23fe840', '23fe905 4883fb15 cmp rbx, 0x15', '23fe909 0f8384000000 jae 0x23fe993', '23fe90f 488d8c24f0000000 lea rcx, [rsp + 0xf0]', '23fe917 ba01000000 mov edx, 1', '23fe91c 4889de mov rsi, rbx', '23fe91f e84c0a2d00 call 0x26cf370', '23fe924 488b5c2438 mov rbx, qword ptr [rsp + 0x38]', '23fe929 e947feffff jmp 0x23fe775', '23fe993 488d9424f0000000 lea rdx, [rsp + 0xf0]', '23fe99b 4889de mov rsi, rbx', '23fe99e ff158c710e04 call qword ptr [rip + 0x40e718c]', '23fe9a4 e97bffffff jmp 0x23fe924', '26cf370 488d42ff lea rax, [rdx - 1]', '26cf374 4839f0 cmp rax, rsi', '26cf377 0f83b0000000 jae 0x26cf42d', '26cf37d 4839f2 cmp rdx, rsi', '26cf380 7501 jne 0x26cf383', '26cf382 c3 ret', '26cf3c7 488b32 mov rsi, qword ptr [rdx]', '26cf3ca 483b72d8 cmp rsi, qword ptr [rdx - 0x28]', '26cf3ce 73ea jae 0x26cf3ba', '26cf41b 4a3b740fb0 cmp rsi, qword ptr [rdi + r9 - 0x50]', '26cf420 4d89c1 mov r9, r8', '26cf423 72cb jb 0x26cf3f0', 'REJECT 23fe7d3 displacement 38->30 bad 4-row transfer [(24, 16), (8, 0), (56, 48), (48, 32), (104, 80), (88, 64), (144, 112), (128, 96)]', '352 cases including 16 declined; length/status + full storage equal 148192 a4b0f5af3ceac03e8078ff2f09ebf35d7e00da702b50560455a9a6b76f1d67f9']

def offline_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_TXT_EXACT else 'offline.txt'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_txt_exact_mismatch(open(_exact_dir / 'offline.txt').read().splitlines()):
    raise AssertionError('offline.txt exact mismatch')


if not __debug__:
    raise RuntimeError("checks require assertions")

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
CRATE = Path("src/node115-stable-record-insertion")
PACKET = Path(__file__).resolve().parent


def body(elf, frames, offset, start, end):
    fde = frames._parse_entry_at(offset - elf.get_section_by_name(".eh_frame")["sh_addr"])
    assert (fde["initial_location"], fde["address_range"]) == (start, end - start)
    pos, = elf.address_offsets(start, end - start)
    elf.stream.seek(pos)
    raw = elf.stream.read(end - start)
    ins = {i.address: i for i in MD.disasm(raw, start)}
    assert sum(i.size for i in ins.values()) == end - start
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in ins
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
        assert src.size == dst.size == 16
        if src.type == cs.CS_OP_MEM:
            assert dst.reg not in pending
            pending[dst.reg] = bases[i.reg_name(src.mem.base)] + src.mem.disp
        else:
            assert dst.type == cs.CS_OP_MEM
            assert len(pending) == 2 - len(pairs) % 2
            pairs.append((pending.pop(src.reg), bases[i.reg_name(dst.mem.base)] + dst.mem.disp))
    assert not pending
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
    assert len(code) == 839 and len(leaf) == 47
    assert [i.address for i in code.values() if i.mnemonic == "call"
            and i.op_str == "0x26cf370"] == [0x23fe91f]
    indirect = code[0x23fe99e]
    slot = indirect.address + indirect.size + indirect.operands[0].mem.disp
    assert slot == 0x64e5b30
    rela = next(r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_offset"] == slot)
    assert (rela["r_info"], rela["r_addend"]) == (8, 0x4f38640)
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
        assert f"{i.mnemonic} {i.op_str}" == expected
    pairs = mapping(code)
    addr = 0x23fe7d3
    damaged = bytearray(code[addr].bytes)
    assert damaged[-1] == 0x38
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
        assert actual == outputs
    print("352 cases including 16 declined; length/status + full storage equal",
          len(actual), hashlib.sha256(actual).hexdigest())


print("RE-001 #3906 python3 research/work-items/RE-001-node115-part-foundation-25-proof/verify.py")
print(platform.python_version(), cs.__version__, elftools.__version__,
      subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
with open("artifacts/node/115/hl-node", "rb") as stream:
    assert hashlib.file_digest(stream, "sha256").hexdigest() == SHA
    print("node #115", SHA)
    stream.seek(0)
    compare(*target(ELFFile(stream)))
