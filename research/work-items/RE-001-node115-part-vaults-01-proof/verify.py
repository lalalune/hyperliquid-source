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

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = Path("artifacts/node/115/hl-node").read_bytes()
if not (hashlib.sha256(data).hexdigest() == digest):
    raise AssertionError()
elf = ELFFile(io.BytesIO(data))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
print(digest, sys.version.split()[0], cs.__version__, elftools.__version__)
text = elf.get_section_by_name(".text")
eh = elf.get_section_by_name(".eh_frame")


def read(section, va, length):
    offset = va - section["sh_addr"]
    if not (0 <= offset <= section["sh_size"] - length):
        raise AssertionError()
    pos = section["sh_offset"] + offset
    return data[pos:pos + length]


def body(fde, start, end):
    length, delta, rel, size = struct.unpack("<IIiI", read(eh, fde, 16))
    cie = fde + 4 - delta
    if not (length == 80 and cie == 0x103d604):
        raise AssertionError()
    # zPLR, R=0x1b (pcrel sdata4)
    header = read(eh, cie, 25)
    if not (header[4:14] == bytes(4) + b"\x01zPLR\0" and header[24] == 0x1b):
        raise AssertionError()
    if not (fde + 8 + rel == start and start + size == end):
        raise AssertionError()
    ins = {i.address: i for i in md.disasm(read(text, start, size), start)}
    if not (sum(i.size for i in ins.values()) == size):
        raise AssertionError()
    print("FDE", hex(fde), hex(start), hex(end), size, len(ins))
    return ins


caller = body(0x12a64c8, 0x44ae320, 0x44ae805)
core = body(0x12a651c, 0x44ae810, 0x44af2e1)
if not (len(core) == 606):
    raise AssertionError()


def show(ins, start, end):
    lines = []
    while start < end:
        i = ins[start]
        line = (i.mnemonic + " " + i.op_str).strip()
        print(hex(start), i.bytes.hex(), line)
        lines.append(line)
        start += i.size
    if not (start == end):
        raise AssertionError()
    return lines


call = caller[0x44ae5ad]
slot = call.address + call.size + struct.unpack("<i", call.bytes[2:])[0]
if not (call.bytes[:2] == b"\xff\x15" and slot == 0x64e7bb0):
    raise AssertionError()
rels = struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
if not ([(typ, dest) for addr, typ, dest in rels if addr == slot] == [(8, 0x44ae810)]):
    raise AssertionError()
print("RELATIVE", hex(slot), "-> 0x44ae810")
xref = show(caller, 0x44ae58e, 0x44ae5ce)
if not (xref[:2] == ["lea rdi, [rsp + 0x180]", "lea rsi, [rsp + 0xc8]"]):
    raise AssertionError()
if not (xref[-4:] == ["mov rax, qword ptr [rsp + 0x180]",
                     "movabs rcx, 0x8000000000000019", "cmp rax, rcx", "jne 0x44ae679"]):
    raise AssertionError()
if not (0x44ae679 in caller):
    raise AssertionError()
entry = show(core, 0x44ae810, 0x44ae8b2)
if not (entry[8:13] == ["mov rbx, rdx", "mov rbp, rsi", "mov r15, qword ptr [rsi]",
                       "cmp r15, 1", "jne 0x44ae86e"]):
    raise AssertionError()
if not (entry[13:22] == entry[27:36] == [
    "movdqu xmm0, xmmword ptr [rbx]", "movdqu xmm1, xmmword ptr [rbp + 0xa0]",
    "pcmpeqb xmm1, xmm0", "movd xmm0, dword ptr [rbx + 0x10]",
    "movd xmm2, dword ptr [rbp + 0xb0]", "pcmpeqb xmm2, xmm0",
    "pand xmm2, xmm1", "pmovmskb eax, xmm2", "cmp eax, 0xffff"]):
    raise AssertionError()
if not (entry[22:27] == ["je 0x44ae86e", "mov word ptr [rdi + 0x10], 0x16",
                        "jmp 0x44aef30", "cmp byte ptr [rbp + 0xb5], 0", "jne 0x44ae8b2"]):
    raise AssertionError()
if not (entry[36:] == ["je 0x44ae8b2", "mov word ptr [rdi + 0x10], 0x17", "jmp 0x44aef30"]):
    raise AssertionError()
if not (show(core, 0x44aef30, 0x44aef42) == [
    "movabs rax, 0x8000000000000019", "mov qword ptr [rdi], rax", "jmp 0x44aeffe"]):
    raise AssertionError()
if not (show(core, 0x44aeffe, 0x44af013) == [
    "mov rax, rdi", "add rsp, 0xf8", "pop rbx", "pop r12", "pop r13",
    "pop r14", "pop r15", "pop rbp", "ret"]):
    raise AssertionError()
if not (next(i.address for i in core.values() if i.mnemonic == "call") == 0x44ae909):
    raise AssertionError()
if not (core[0x44ae909].op_str == "0x44a9430" and 0x44ae8b2 in core):
    raise AssertionError()


def compare(machine):
    for site in (0x44ae833, 0x44ae877):
        native = read(text, site, 41)
        diff = [(k, a, b) for k, (a, b) in enumerate(zip(native, machine[:41])) if a != b]
        if not (diff == [(3, 3, 2), (7, 141, 142), (19, 67, 66), (24, 149, 150)]):
            raise AssertionError(diff)
        print(hex(site), "37/41 raw; offset,target,built", diff)
    if not (machine[91:104] == read(text, 0x44aef30, 13)):
        raise AssertionError()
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
    if not (result == expected):
        raise AssertionError()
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
