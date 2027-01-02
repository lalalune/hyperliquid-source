"""Offline RE-001 #3906. Run from the project root without Python -O."""
import hashlib
import struct
import subprocess
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
node = Path("artifacts/node/115/hl-node")
raw = node.read_bytes()
if not (hashlib.sha256(raw).hexdigest() == digest):
    raise AssertionError()
print("RE-001 #3906 node #115", digest, "capstone", cs.__version__)
with node.open("rb") as stream:
    elf = ELFFile(stream)
    if not (elf["e_machine"] == "EM_X86_64"):
        raise AssertionError()
    segments = [(s["p_vaddr"], s["p_filesz"], s["p_offset"])
                for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
    rel = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if t == 8}
    eh = elf.get_section_by_name(".eh_frame")


def read(a, n):
    off, = [o+a-v for v, size, o in segments if v <= a and a+n <= v+size]
    return raw[off:off+n]


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
slot = 0x64e4ea8
if not (rel[slot] == 0x4524e40):
    raise AssertionError()


def body(fde, start, size):
    if not (eh["sh_addr"] <= fde < eh["sh_addr"] + eh["sh_size"]):
        raise AssertionError()
    length, back, delta, extent = struct.unpack("<IIiI", read(fde, 16))
    if not (length >= 12 and fde+4-back == 0x103d604):
        raise AssertionError()
    if not ((fde+8+delta, extent) == (start, size)):
        raise AssertionError()
    code = read(start, size)
    ins = list(md.disasm(code, start))
    if not (ins[-1].address + ins[-1].size == start+size):
        raise AssertionError()
    print(f"fde {fde:#x} [{start:#x},{start+size:#x}) {size} bytes")
    return code, ins


def rip(i):
    op = i.operands[-1]
    if not (op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP):
        raise AssertionError()
    return i.address + i.size + op.mem.disp


def show(i):
    print(f" {i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


_, recorder = body(0x12aa518, 0x4524e40, 369)
rec = {i.address: i for i in recorder}
for a, op in [(0x4524e7e, "movups xmm0, xmmword ptr [rsi]"),
              (0x4524e81, "mov eax, dword ptr [rsi + 0x10]"),
              (0x4524ea2, "call 0x3cded00")]:
    if not (rec[a].mnemonic+" "+rec[a].op_str == op):
        raise AssertionError()
    show(rec[a])


def check(code, start, kind, wide, verbose):
    ins = list(md.disasm(code, start))
    calls = [j for j, i in enumerate(ins) if i.mnemonic == "call"
             and i.op_str.startswith("qword ptr [rip") and rip(i) == slot]
    if not (len(calls) == 2):
        raise AssertionError()
    for j, line, col in zip(calls, (107, 123), (28, 32)):
        loc, tag, call = ins[j-2:j+1]
        if not (loc.mnemonic == "lea" and loc.op_str.startswith("rsi, ")):
            raise AssertionError()
        if not ((tag.mnemonic, tag.op_str) == ("mov", f"edi, {kind:#x}")):
            raise AssertionError("kind")
        a = rip(loc)
        n, ln, c = struct.unpack("<QII", read(a+8, 16))
        if not ((read(rel[a], n), ln, c) == (b"l1/src/abci/hash_signature_tracker.rs", line, col)):
            raise AssertionError()
        if line == 107:
            load, copy, neg, jump, ptr = ins[j-7:j-2]
            reg, off = ("rbx", 0x130) if wide else ("r14", 0xf0)
            if not (load.mnemonic == "mov" and load.op_str == f"{reg}, qword ptr [rsp + {off:#x}]"):
                raise AssertionError()
            if not (copy.mnemonic == "mov" and copy.op_str == "rax, "+reg):
                raise AssertionError()
            if not (neg.mnemonic == "neg" and neg.op_str == "rax"):
                raise AssertionError()
            if not (ptr.mnemonic == "mov" and ptr.op_str.endswith(f"[rsp + {off+8:#x}]")):
                raise AssertionError()
            test, zero, shift = ins[j+1:j+4]
            if not (test.mnemonic == "test" and test.op_str == f"{reg}, {reg}"):
                raise AssertionError()
            if not (zero.mnemonic == "je" and zero.op_str == jump.op_str):
                raise AssertionError()
            if not (shift.mnemonic == "shl" and shift.op_str == f"{reg}, 5"):
                raise AssertionError()
            if not (jump.mnemonic == "jo" and jump.operands[0].imm == ins[j+8].address):
                raise AssertionError("sentinel")
            if not (ins[j+7].mnemonic == "call" and rel[rip(ins[j+7])] == 0x635de30):
                raise AssertionError()
            window = ins[j-7:j+3]
        else:
            seq = ins[j-20:j-2]
            base = 0x170 if wide else 0x130
            if not ([(i.mnemonic, i.op_str) for i in seq[0:4:2]] == [
                ("movdqu", f"xmm0, xmmword ptr [rsp + {base+16:#x}]"),
                ("movdqu", f"xmm1, xmmword ptr [rsp + {base:#x}]")]):
                raise AssertionError()
            for i in seq[1:2] + seq[3:11]:
                if not (i.mnemonic in ("movaps", "movups", "movdqa", "movdqu")):
                    raise AssertionError()
                if not (not i.op_str.startswith(("xmm0,", "xmm1,"))):
                    raise AssertionError()
            if not ([i.mnemonic+" "+i.op_str for i in seq[-7:]] == [
                "pcmpeqb xmm0, xmmword ptr [rsp + 0x1a0]",
                "pcmpeqb xmm1, xmmword ptr [rsp + 0x190]",
                "movaps xmmword ptr [rsp + 0x60], xmm2",
                "pand xmm1, xmm0", "pmovmskb eax, xmm1", "cmp eax, 0xffff",
                f"je {call.address+call.size:#x}"]):
                raise AssertionError("mask")
            window = seq[:3] + ins[j-9:j+1]
        if verbose:
            print(f" {call.address:#x} via {slot:#x} -> {rel[slot]:#x} K{kind} Location {a:#x} hash_signature_tracker.rs:{ln}:{c}")
            if start == 0x27606d0:
                for i in window:
                    show(i)
    return ins[calls[0]-4].address, ins[calls[0]-1].address+1, ins[calls[1]-4].address+1


for fde, start, size, kind in [
        (0x1137524, 0x27606d0, 1260, 10), (0x11375bc, 0x2760bc0, 1260, 11),
        (0x13b2998, 0x5afa7f0, 1491, 10), (0x13b2a44, 0x5afadd0, 1491, 11)]:
    code, _ = body(fde, start, size)
    offsets = check(code, start, kind, size == 1491, True)
    for addr, reason in zip(offsets, ("sentinel", "kind", "mask")):
        corrupt = bytearray(code)
        corrupt[addr-start] ^= 1
        try:
            check(bytes(corrupt), start, kind, size == 1491, False)
        except AssertionError as e:
            if not (str(e) == reason):
                raise AssertionError((addr, e))
        else:
            raise AssertionError("accepted mutation")
print("8 edges verified, 12 in-memory corruptions rejected (JO, kind, comparison mask)", flush=True)
subprocess.run(["rustc", "+1.95.0", "-V"], check=True)
subprocess.run(["cargo", "+1.95.0", "test", "--release", "--locked", "--offline", "-j2",
                "--manifest-path", "src/node115-overflow-event/Cargo.toml"], check=True)
