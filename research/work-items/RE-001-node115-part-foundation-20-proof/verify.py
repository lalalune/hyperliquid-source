"""RE-001 #3906. Offline linked-VA checks and independent Rust tests."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("assertions required")
os.chdir(Path(__file__).resolve().parents[3])
capture = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(capture.read_bytes()).hexdigest()
if not (digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
print("RE-001 #3906 node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
engine = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
engine.detail = True
stream = capture.open("rb")
elf = ELFFile(stream)


def read(va, count):
    offset, = elf.address_offsets(va, count)
    stream.seek(offset)
    data = stream.read(count)
    if not (len(data) == count):
        raise AssertionError()
    return data


def frame(addr, start, end, expected):
    # DWARF32 .eh_frame, pcrel sdata4 initial location.
    size, back, delta, length = struct.unpack("<IIiI", read(addr, 16))
    cie = addr + 4 - back
    if not (read(cie + 4, 4) == bytes(4)):
        raise AssertionError()
    if not (size >= 12 and addr + 8 + delta == start and start + length == end):
        raise AssertionError()
    raw = read(start, length)
    if not (hashlib.sha256(raw).hexdigest() == expected):
        raise AssertionError()
    ins = {i.address: i for i in engine.disasm(raw, start)}
    if not (sum(i.size for i in ins.values()) == length):
        raise AssertionError()
    print(f"FDE {addr:#x} CIE {cie:#x} [{start:#x},{end:#x}) {length} bytes {len(ins)} insns", expected)
    return ins


leaf = frame(0xfe21e0, 0x5c948e0, 0x5c94a72,
             "9dc5d694a594a747bbaeee5e081cc0bfcf5c0c5d530f725ce6da37ad51e0663c")
if not (not any(i.group(cs.CS_GRP_CALL) for i in leaf.values())):
    raise AssertionError()
body = frame(0x13cc970, 0x5c83460, 0x5c84111,
             "28082d30c2e026677f68ef5821d765f96b36d8d669fc63734ff99caf7e483c1e")


def reachable(skip=None):
    pending = [0x5c83460]
    seen = set()
    while pending:
        pc = pending.pop()
        if pc == skip or pc in seen:
            continue
        seen.add(pc)
        i = body[pc]
        if i.group(cs.CS_GRP_JUMP):
            if pc == 0x5c83765 and i.mnemonic == "jmp":  # post-epilogue tail exit
                continue
            if not (i.operands[0].type == cs.x86.X86_OP_IMM):
                raise AssertionError()
            pending.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret", "ud2", "int3"):
            pending.append(pc + i.size)
    return seen


accept = 0x5c83f1e
if not (accept in reachable()):
    raise AssertionError()
for pc in (0x5c83722, 0x5c839b9, 0x5c839c7, 0x5c839ce, 0x5c83ea9,
           0x5c83eb1, 0x5c83ebd, 0x5c83ed0, 0x5c83ed8):
    if not (accept not in reachable(pc)):
        raise AssertionError(hex(pc))
print("9 split/call/compare instructions dominate success in direct CFG")


def rip(pc):
    i = body[pc]
    return pc + i.size + i.operands[-1].mem.disp


if not (read(rip(0x5c8368f), 16) == b".gnu_debugaltlin"):
    raise AssertionError()
if not (read(rip(0x5c8369f), 16) == b"k" + bytes(15)):
    raise AssertionError()
if not (body[0x5c83ea9].operands[0].imm == min(leaf)):
    raise AssertionError()
slot = rip(0x5c83ed0)
rela = elf.get_section_by_name(".rela.dyn")
entry = next(r for r in rela.iter_relocations() if r["r_offset"] == slot)
if not (entry["r_info_type"] == 6):
    raise AssertionError()
if not (elf.get_section(rela["sh_link"]).get_symbol(entry["r_info_sym"]).name == "bcmp"):
    raise AssertionError()
print(".gnu_debugaltlink", hex(slot), "GLOB_DAT bcmp")
for lo, hi in ((0x5c8368f, 0x5c836b4), (0x5c836dc, 0x5c836e4),
               (0x5c83717, 0x5c83730), (0x5c839b0, 0x5c839ce),
               (0x5c83ea2, 0x5c83ed8)):
    for pc, i in body.items():
        if lo <= pc <= hi:
            print(f"{pc:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}")
note = elf.get_section(3)
if not (note.name == ".note.gnu.build-id" and note["sh_offset"] == 0x31c):
    raise AssertionError()
if not (note.data()[:16] == struct.pack("<III", 4, 20, 3) + b"GNU\0"):
    raise AssertionError()
print("capture NOTE", note.data().hex(), flush=True)
stream.close()
os.environ["NODE115_CAPTURE"] = str(capture.resolve())
subprocess.run(["rustc", "+1.95.0", "-V"], check=True)
for part in ("", "/altlink"):
    cmd = ["cargo", "+1.95.0", "test", "--quiet", "--offline", "--locked", "-j2",
           "--target-dir", "work/p20-target", "--manifest-path",
           f"src/node115-elf-build-id{part}/Cargo.toml", "--tests", "--",
           "--include-ignored", "--nocapture"]
    print(" ".join(cmd), flush=True)
    subprocess.run(cmd, check=True)
