"""Replay from repository root. Only the independent Rust probe is run."""
import hashlib
import io
import struct
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

EXPECTED_OFFLINE_LOG_EXACT = ['a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 3.12.3 5.0.7 0.32', 'FDE 0x12a64c8 0x44ae320 0x44ae805 1253 239', 'FDE 0x12a651c 0x44ae810 0x44af2e1 2769 606', 'RELATIVE 0x64e7bb0 -> 0x44ae810', '0x44ae58e 488dbc2480010000 lea rdi, [rsp + 0x180]', '0x44ae596 488db424c8000000 lea rsi, [rsp + 0xc8]', '0x44ae59e 4889ca mov rdx, rcx', '0x44ae5a1 4889c1 mov rcx, rax', '0x44ae5a4 4d89c8 mov r8, r9', '0x44ae5a7 41b901000000 mov r9d, 1', '0x44ae5ad ff15fd950302 call qword ptr [rip + 0x20395fd]', '0x44ae5b3 488b842480010000 mov rax, qword ptr [rsp + 0x180]', '0x44ae5bb 48b91900000000000080 movabs rcx, 0x8000000000000019', '0x44ae5c5 4839c8 cmp rax, rcx', '0x44ae5c8 0f85ab000000 jne 0x44ae679', '0x44ae810 55 push rbp', '0x44ae811 4157 push r15', '0x44ae813 4156 push r14', '0x44ae815 4155 push r13', '0x44ae817 4154 push r12', '0x44ae819 53 push rbx', '0x44ae81a 4881ecf8000000 sub rsp, 0xf8', '0x44ae821 4989cd mov r13, rcx', '0x44ae824 4889d3 mov rbx, rdx', '0x44ae827 4889f5 mov rbp, rsi', '0x44ae82a 4c8b3e mov r15, qword ptr [rsi]', '0x44ae82d 4983ff01 cmp r15, 1', '0x44ae831 753b jne 0x44ae86e', '0x44ae833 f30f6f03 movdqu xmm0, xmmword ptr [rbx]', '0x44ae837 f30f6f8da0000000 movdqu xmm1, xmmword ptr [rbp + 0xa0]', '0x44ae83f 660f74c8 pcmpeqb xmm1, xmm0', '0x44ae843 660f6e4310 movd xmm0, dword ptr [rbx + 0x10]', '0x44ae848 660f6e95b0000000 movd xmm2, dword ptr [rbp + 0xb0]', '0x44ae850 660f74d0 pcmpeqb xmm2, xmm0', '0x44ae854 660fdbd1 pand xmm2, xmm1', '0x44ae858 660fd7c2 pmovmskb eax, xmm2', '0x44ae85c 3dffff0000 cmp eax, 0xffff', '0x44ae861 740b je 0x44ae86e', '0x44ae863 66c747101600 mov word ptr [rdi + 0x10], 0x16', '0x44ae869 e9c2060000 jmp 0x44aef30', '0x44ae86e 80bdb500000000 cmp byte ptr [rbp + 0xb5], 0', '0x44ae875 753b jne 0x44ae8b2', '0x44ae877 f30f6f03 movdqu xmm0, xmmword ptr [rbx]', '0x44ae87b f30f6f8da0000000 movdqu xmm1, xmmword ptr [rbp + 0xa0]', '0x44ae883 660f74c8 pcmpeqb xmm1, xmm0', '0x44ae887 660f6e4310 movd xmm0, dword ptr [rbx + 0x10]', '0x44ae88c 660f6e95b0000000 movd xmm2, dword ptr [rbp + 0xb0]', '0x44ae894 660f74d0 pcmpeqb xmm2, xmm0', '0x44ae898 660fdbd1 pand xmm2, xmm1', '0x44ae89c 660fd7c2 pmovmskb eax, xmm2', '0x44ae8a0 3dffff0000 cmp eax, 0xffff', '0x44ae8a5 740b je 0x44ae8b2', '0x44ae8a7 66c747101700 mov word ptr [rdi + 0x10], 0x17', '0x44ae8ad e97e060000 jmp 0x44aef30', '0x44aef30 48b81900000000000080 movabs rax, 0x8000000000000019', '0x44aef3a 488907 mov qword ptr [rdi], rax', '0x44aef3d e9bc000000 jmp 0x44aeffe', '0x44aeffe 4889f8 mov rax, rdi', '0x44af001 4881c4f8000000 add rsp, 0xf8', '0x44af008 5b pop rbx', '0x44af009 415c pop r12', '0x44af00b 415d pop r13', '0x44af00d 415e pop r14', '0x44af00f 415f pop r15', '0x44af011 5d pop rbp', '0x44af012 c3 ret', 'rustc 1.95.0 (59807616e 2026-04-14)', '.text._ZN6guards13apply_prelude17hc3de3be888fc2386E f30f6f02f30f6f8ea0000000660f74c8660f6e4210660f6e96b0000000660f74d0660fdbd1660fd7c231c93dffff00000f95c148833e01750b66ba160085c97516b001c380beb500000000b001751b66ba170085c974136689571048b8190000000000008048890731c0c3', '0x0 f30f6f02 movdqu xmm0, xmmword ptr [rdx]', '0x4 f30f6f8ea0000000 movdqu xmm1, xmmword ptr [rsi + 0xa0]', '0xc 660f74c8 pcmpeqb xmm1, xmm0', '0x10 660f6e4210 movd xmm0, dword ptr [rdx + 0x10]', '0x15 660f6e96b0000000 movd xmm2, dword ptr [rsi + 0xb0]', '0x1d 660f74d0 pcmpeqb xmm2, xmm0', '0x21 660fdbd1 pand xmm2, xmm1', '0x25 660fd7c2 pmovmskb eax, xmm2', '0x29 31c9 xor ecx, ecx', '0x2b 3dffff0000 cmp eax, 0xffff', '0x30 0f95c1 setne cl', '0x33 48833e01 cmp qword ptr [rsi], 1', '0x37 750b jne 0x44', '0x39 66ba1600 mov dx, 0x16', '0x3d 85c9 test ecx, ecx', '0x3f 7516 jne 0x57', '0x41 b001 mov al, 1', '0x43 c3 ret', '0x44 80beb500000000 cmp byte ptr [rsi + 0xb5], 0', '0x4b b001 mov al, 1', '0x4d 751b jne 0x6a', '0x4f 66ba1700 mov dx, 0x17', '0x53 85c9 test ecx, ecx', '0x55 7413 je 0x6a', '0x57 66895710 mov word ptr [rdi + 0x10], dx', '0x5b 48b81900000000000080 movabs rax, 0x8000000000000019', '0x65 488907 mov qword ptr [rdi], rax', '0x68 31c0 xor eax, eax', '0x6a c3 ret', '0x44ae833 37/41 raw; offset,target,built [(3, 3, 2), (7, 141, 142), (19, 67, 66), (24, 149, 150)]', '0x44ae877 37/41 raw; offset,target,built [(3, 3, 2), (7, 141, 142), (19, 67, 66), (24, 149, 150)]', '0x44aef30 13/13 raw', 'rejected corrupt tail displacement [(3, 3, 2), (7, 141, 142), (19, 67, 66), (20, 16, 17), (24, 149, 150)]', 'pass,16,17 [164480, 40960, 640] total 206080 b90f23e712d297a4e66f96dedc8c40826b67c3137ccb983175d677f3658de57e']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == digest
elf = ELFFile(io.BytesIO(data))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
print(digest, sys.version.split()[0], cs.__version__, elftools.__version__)
text = elf.get_section_by_name(".text")
eh = elf.get_section_by_name(".eh_frame")


def read(section, va, length):
    offset = va - section["sh_addr"]
    assert 0 <= offset <= section["sh_size"] - length
    pos = section["sh_offset"] + offset
    return data[pos:pos + length]


def body(fde, start, end):
    length, delta, rel, size = struct.unpack("<IIiI", read(eh, fde, 16))
    cie = fde + 4 - delta
    assert length == 80 and cie == 0x103d604
    # zPLR, R=0x1b (pcrel sdata4)
    header = read(eh, cie, 25)
    assert header[4:14] == bytes(4) + b"\x01zPLR\0" and header[24] == 0x1b
    assert fde + 8 + rel == start and start + size == end
    ins = {i.address: i for i in md.disasm(read(text, start, size), start)}
    assert sum(i.size for i in ins.values()) == size
    print("FDE", hex(fde), hex(start), hex(end), size, len(ins))
    return ins


caller = body(0x12a64c8, 0x44ae320, 0x44ae805)
core = body(0x12a651c, 0x44ae810, 0x44af2e1)
assert len(core) == 606


def show(ins, start, end):
    lines = []
    while start < end:
        i = ins[start]
        line = (i.mnemonic + " " + i.op_str).strip()
        print(hex(start), i.bytes.hex(), line)
        lines.append(line)
        start += i.size
    assert start == end
    return lines


call = caller[0x44ae5ad]
slot = call.address + call.size + struct.unpack("<i", call.bytes[2:])[0]
assert call.bytes[:2] == b"\xff\x15" and slot == 0x64e7bb0
rels = struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
assert [(typ, dest) for addr, typ, dest in rels if addr == slot] == [(8, 0x44ae810)]
print("RELATIVE", hex(slot), "-> 0x44ae810")
xref = show(caller, 0x44ae58e, 0x44ae5ce)
assert xref[:2] == ["lea rdi, [rsp + 0x180]", "lea rsi, [rsp + 0xc8]"]
assert xref[-4:] == ["mov rax, qword ptr [rsp + 0x180]",
                     "movabs rcx, 0x8000000000000019", "cmp rax, rcx", "jne 0x44ae679"]
assert 0x44ae679 in caller
entry = show(core, 0x44ae810, 0x44ae8b2)
assert entry[8:13] == ["mov rbx, rdx", "mov rbp, rsi", "mov r15, qword ptr [rsi]",
                       "cmp r15, 1", "jne 0x44ae86e"]
assert entry[13:22] == entry[27:36] == [
    "movdqu xmm0, xmmword ptr [rbx]", "movdqu xmm1, xmmword ptr [rbp + 0xa0]",
    "pcmpeqb xmm1, xmm0", "movd xmm0, dword ptr [rbx + 0x10]",
    "movd xmm2, dword ptr [rbp + 0xb0]", "pcmpeqb xmm2, xmm0",
    "pand xmm2, xmm1", "pmovmskb eax, xmm2", "cmp eax, 0xffff"]
assert entry[22:27] == ["je 0x44ae86e", "mov word ptr [rdi + 0x10], 0x16",
                        "jmp 0x44aef30", "cmp byte ptr [rbp + 0xb5], 0", "jne 0x44ae8b2"]
assert entry[36:] == ["je 0x44ae8b2", "mov word ptr [rdi + 0x10], 0x17", "jmp 0x44aef30"]
assert show(core, 0x44aef30, 0x44aef42) == [
    "movabs rax, 0x8000000000000019", "mov qword ptr [rdi], rax", "jmp 0x44aeffe"]
assert show(core, 0x44aeffe, 0x44af013) == [
    "mov rax, rdi", "add rsp, 0xf8", "pop rbx", "pop r12", "pop r13",
    "pop r14", "pop r15", "pop rbp", "ret"]
assert next(i.address for i in core.values() if i.mnemonic == "call") == 0x44ae909
assert core[0x44ae909].op_str == "0x44a9430" and 0x44ae8b2 in core


def compare(machine):
    for site in (0x44ae833, 0x44ae877):
        native = read(text, site, 41)
        diff = [(k, a, b) for k, (a, b) in enumerate(zip(native, machine[:41])) if a != b]
        assert diff == [(3, 3, 2), (7, 141, 142), (19, 67, 66), (24, 149, 150)], diff
        print(hex(site), "37/41 raw; offset,target,built", diff)
    assert machine[91:104] == read(text, 0x44aef30, 13)
    print("0x44aef30 13/13 raw")


def vectors(exe):
    requests, expected = bytearray(), bytearray()
    counts = [0, 0, 0]
    for mode in (0, 1, 2, 0x100000001, 2**64 - 1):
        for policy in range(256):
            ctx = bytearray(range(182))
            ctx[:8] = mode.to_bytes(8, "little")
            ctx[180:182] = bytes([policy ^ 255, policy])
            for bit in range(-1, 160):
                incoming = ctx[160:180]
                if bit >= 0:
                    incoming[bit // 8] ^= 1 << (bit % 8)
                out = bytearray((k + policy) % 256 for k in range(18))
                requests.extend(ctx + incoming + out)
                # MOVD zero extends both tails. PAND folds lanes 16..19 onto 0..3.
                mask = 0xffff
                for k, value in enumerate(incoming):
                    if value != ctx[160 + k]:
                        mask &= ~(1 << (k % 16))
                store = None
                if mask != 0xffff:
                    if mode == 1:
                        store = 0x44ae863
                    elif not policy:
                        store = 0x44ae8a7
                if store:
                    out[16:] = core[store].bytes[-2:]
                    out[:8] = core[0x44aef30].bytes[2:]
                counts[[None, 0x44ae863, 0x44ae8a7].index(store)] += 1
                expected.append(int(store is None))
                expected.extend(out)
    result = subprocess.check_output([exe], input=requests)
    assert result == expected
    print("pass,16,17", counts, "total", sum(counts), hashlib.sha256(result).hexdigest())


Path("work").mkdir(exist_ok=True)
with TemporaryDirectory(dir="work") as tmp:
    rust = ["rustc", "+1.95.0", "--edition=2021", "-O"]
    print(subprocess.check_output(rust[:2] + ["--version"], text=True).strip())
    lib = Path(tmp) / "libguards.rlib"
    obj = Path(tmp) / "guards.o"
    exe = Path(tmp) / "probe"
    subprocess.run(rust + ["--crate-name=guards", "--crate-type=rlib",
                           f"--emit=obj={obj},link={lib}",
                           "src/node115-vault-identity-guards/src/lib.rs"], check=True)
    subprocess.run(rust + [packet / "probe.rs", "--extern", f"guards={lib}", "-o", exe], check=True)
    built = ELFFile(io.BytesIO(obj.read_bytes()))
    section, = [s for s in built.iter_sections() if "apply_prelude" in s.name and s.name.startswith(".text.")]
    code = section.data()
    print(section.name, code.hex())
    show({i.address: i for i in md.disasm(code, 0)}, 0, len(code))
    compare(code)
    corrupt = bytearray(code)
    corrupt[20] ^= 1  # incoming tail displacement +16 -> +17
    try:
        compare(corrupt)
    except AssertionError as error:
        print("rejected corrupt tail displacement", error)
    else:
        raise AssertionError("accepted corrupt object")
    vectors(exe)
