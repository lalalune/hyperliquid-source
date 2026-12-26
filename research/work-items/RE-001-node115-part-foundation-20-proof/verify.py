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

EXPECTED_OFFLINE_TXT_EXACT = ['RE-001 #3906 node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7 pyelftools 0.32', 'FDE 0xfe21e0 CIE 0xca6ed8 [0x5c948e0,0x5c94a72) 402 bytes 112 insns 9dc5d694a594a747bbaeee5e081cc0bfcf5c0c5d530f725ce6da37ad51e0663c', 'FDE 0x13cc970 CIE 0x103d604 [0x5c83460,0x5c84111) 3249 bytes 660 insns 28082d30c2e026677f68ef5821d765f96b36d8d669fc63734ff99caf7e483c1e', '9 split/call/compare instructions dominate success in direct CFG', '.gnu_debugaltlink 0x64df9f8 GLOB_DAT bcmp', '5c8368f 660f740509d07cfa     pcmpeqb xmm0, xmmword ptr [rip - 0x5832ff7]', '5c83697 0fb64310             movzx eax, byte ptr [rbx + 0x10]', '5c8369b 660f6ec8             movd xmm1, eax', '5c8369f 660f740de9ea7cfa     pcmpeqb xmm1, xmmword ptr [rip - 0x5831517]', '5c836a7 660fdbc8             pand xmm1, xmm0', '5c836ab 660fd7c1             pmovmskb eax, xmm1', '5c836af 3dffff0000           cmp eax, 0xffff', '5c836b4 0f8576ffffff         jne 0x5c83630', '5c836dc 4e8b642820           mov r12, qword ptr [rax + r13 + 0x20]', '5c836e1 4d85e4               test r12, r12', '5c836e4 0f8400070000         je 0x5c83dea', '5c83717 31c0                 xor eax, eax', '5c83719 4889cb               mov rbx, rcx', '5c8371c 41807c050000         cmp byte ptr [r13 + rax], 0', '5c83722 0f8488020000         je 0x5c839b0', '5c83728 48ffc0               inc rax', '5c8372b 4939c4               cmp r12, rax', '5c8372e 75ec                 jne 0x5c8371c', '5c83730 e9b5060000           jmp 0x5c83dea', '5c839b0 4889c1               mov rcx, rax', '5c839b3 48f7d1               not rcx', '5c839b6 4c01e1               add rcx, r12', '5c839b9 48898dd8feffff       mov qword ptr [rbp - 0x128], rcx', '5c839c0 4a8d0c28             lea rcx, [rax + r13]', '5c839c4 48ffc1               inc rcx', '5c839c7 48898de0feffff       mov qword ptr [rbp - 0x120], rcx', '5c839ce 488945b8             mov qword ptr [rbp - 0x48], rax', '5c83ea2 488dbd50fcffff       lea rdi, [rbp - 0x3b0]', '5c83ea9 e8320a0100           call 0x5c948e0', '5c83eae 4885c0               test rax, rax', '5c83eb1 7427                 je 0x5c83eda', '5c83eb3 48f7d2               not rdx', '5c83eb6 4c01e2               add rdx, r12', '5c83eb9 483b55b8             cmp rdx, qword ptr [rbp - 0x48]', '5c83ebd 751b                 jne 0x5c83eda', '5c83ebf 4889c7               mov rdi, rax', '5c83ec2 488bb5e0feffff       mov rsi, qword ptr [rbp - 0x120]', '5c83ec9 488b95d8feffff       mov rdx, qword ptr [rbp - 0x128]', '5c83ed0 ff1522bb8500         call qword ptr [rip + 0x85bb22]', '5c83ed6 85c0                 test eax, eax', '5c83ed8 7444                 je 0x5c83f1e', 'capture NOTE 040000001400000003000000474e5500ac2880fcda5e49007a8e4fb1ea6aa7dd1b2eae01', 'rustc 1.95.0 (59807616e 2026-04-14)', 'cargo +1.95.0 test --quiet --offline --locked -j2 --target-dir work/p20-target --manifest-path src/node115-elf-build-id/Cargo.toml --tests -- --include-ignored --nocapture', 'running 0 tests', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 0 tests', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 1 test', '.', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 2 tests', '..', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'cargo +1.95.0 test --quiet --offline --locked -j2 --target-dir work/p20-target --manifest-path src/node115-elf-build-id/altlink/Cargo.toml --tests -- --include-ignored --nocapture', 'running 0 tests', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 3 tests', '..capture and rebased NOTE accepted, 20 byte flips, 21 length changes and wrong type rejected', '.', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.11s']

def offline_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_TXT_EXACT else 'offline.txt'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_txt_exact_mismatch(open(_exact_dir / 'offline.txt').read().splitlines()):
    raise AssertionError('offline.txt exact mismatch')


if not __debug__:
    sys.exit("assertions required")
os.chdir(Path(__file__).resolve().parents[3])
capture = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(capture.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-001 #3906 node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
engine = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
engine.detail = True
stream = capture.open("rb")
elf = ELFFile(stream)


def read(va, count):
    offset, = elf.address_offsets(va, count)
    stream.seek(offset)
    data = stream.read(count)
    assert len(data) == count
    return data


def frame(addr, start, end, expected):
    # DWARF32 .eh_frame, pcrel sdata4 initial location.
    size, back, delta, length = struct.unpack("<IIiI", read(addr, 16))
    cie = addr + 4 - back
    assert read(cie + 4, 4) == bytes(4)
    assert size >= 12 and addr + 8 + delta == start and start + length == end
    raw = read(start, length)
    assert hashlib.sha256(raw).hexdigest() == expected
    ins = {i.address: i for i in engine.disasm(raw, start)}
    assert sum(i.size for i in ins.values()) == length
    print(f"FDE {addr:#x} CIE {cie:#x} [{start:#x},{end:#x}) {length} bytes {len(ins)} insns", expected)
    return ins


leaf = frame(0xfe21e0, 0x5c948e0, 0x5c94a72,
             "9dc5d694a594a747bbaeee5e081cc0bfcf5c0c5d530f725ce6da37ad51e0663c")
assert not any(i.group(cs.CS_GRP_CALL) for i in leaf.values())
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
            assert i.operands[0].type == cs.x86.X86_OP_IMM
            pending.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret", "ud2", "int3"):
            pending.append(pc + i.size)
    return seen


accept = 0x5c83f1e
assert accept in reachable()
for pc in (0x5c83722, 0x5c839b9, 0x5c839c7, 0x5c839ce, 0x5c83ea9,
           0x5c83eb1, 0x5c83ebd, 0x5c83ed0, 0x5c83ed8):
    assert accept not in reachable(pc), hex(pc)
print("9 split/call/compare instructions dominate success in direct CFG")


def rip(pc):
    i = body[pc]
    return pc + i.size + i.operands[-1].mem.disp


assert read(rip(0x5c8368f), 16) == b".gnu_debugaltlin"
assert read(rip(0x5c8369f), 16) == b"k" + bytes(15)
assert body[0x5c83ea9].operands[0].imm == min(leaf)
slot = rip(0x5c83ed0)
rela = elf.get_section_by_name(".rela.dyn")
entry = next(r for r in rela.iter_relocations() if r["r_offset"] == slot)
assert entry["r_info_type"] == 6
assert elf.get_section(rela["sh_link"]).get_symbol(entry["r_info_sym"]).name == "bcmp"
print(".gnu_debugaltlink", hex(slot), "GLOB_DAT bcmp")
for lo, hi in ((0x5c8368f, 0x5c836b4), (0x5c836dc, 0x5c836e4),
               (0x5c83717, 0x5c83730), (0x5c839b0, 0x5c839ce),
               (0x5c83ea2, 0x5c83ed8)):
    for pc, i in body.items():
        if lo <= pc <= hi:
            print(f"{pc:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}")
note = elf.get_section(3)
assert note.name == ".note.gnu.build-id" and note["sh_offset"] == 0x31c
assert note.data()[:16] == struct.pack("<III", 4, 20, 3) + b"GNU\0"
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
