"""Offline caller handoffs, from project root. No ELF execution."""
import hashlib
from pathlib import Path
import subprocess
import sys

import capstone

if not __debug__:
    raise SystemExit("assertions required")
node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, sys.version, capstone.__version__, flush=True)


def run(*args):
    print(" ".join(map(str, args)), flush=True)
    return subprocess.check_output(args, text=True)


print(run("readelf", "-v").splitlines()[0], run("rustc", "+1.95.0", "-Vv"))
text, = [s.split() for s in run("readelf", "-WS", node).splitlines() if " .text " in s]
bias = int(text[3], 16) - int(text[4], 16)
assert bias == 4096
print(text)
frames = run("readelf", "-wf", node)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ins = {}
for start, end in [(0x2c02dd0,0x2c03083),(0x44d7b10,0x44d7f07),
                   (0x3f0eb10,0x3f0ed7a),(0x368c5b0,0x368d379),
                   (0x36872c0,0x36874d1),(0x422e0f0,0x422e273)]:
    marker = f"pc={start:016x}..{end:016x}"
    assert frames.count(marker) == 1
    print(marker)
    body = list(md.disasm(data[start-bias:end-bias],start))
    assert body[-1].address + body[-1].size == end
    ins.update((i.address,i) for i in body)
del frames
slots = run("readelf", "-Wr", node).splitlines()
for slot, dest in [(0x64e7a68,0x44d7b10),(0x64e6478,0x36ca5b0)]:
    row, = [s for s in slots if s.startswith(f"{slot:016x} ")]
    assert row.split()[2:] == ["R_X86_64_RELATIVE",f"{dest:x}"]
    print(row)

edges = {
    0x2c02e38:"slot 0x64e7a68",0x44d7b76:"slot 0x64e6478",
    0x44d7b95:"cmp eax, 0x1a2",0x44d7b9a:"jne 0x44d7cbd",
    0x44d7c24:"mov r15, qword ptr [r14 + 0x98]",0x44d7c41:"je 0x44d7d90",
    0x44d7c58:"call 0x35be450",0x44d7c62:"je 0x44d7d90",
    0x44d7d1f:"call 0x455a430",0x44d7d26:"jne 0x44d7d90",
    0x44d7d28:"cmp rdx, qword ptr [r14 + 0xb0]",0x44d7d2f:"jae 0x44d7d90",
    0x44d7d90:"mov word ptr [rbx], 0x94",0x44d7da9:"ret",
    0x44d7daa:"lea r13, [r14 + 0xb8]",0x44d7df5:"call 0x3f0eb10",
    0x3f0eb42:"call 0x368c5b0",0x368cdf3:"call 0x36872c0",
    0x368cdf8:"mov r14d, eax",0x368ce2a:"call 0x3cdf6b0",
    0x368ce2f:"test r14b, r14b",0x368ce32:"jne 0x368c6a1",
    0x368ce40:"call 0x36872c0",0x368ce45:"test al, al",0x368ce47:"je 0x368c6a1",
    0x368ce4d:"mov byte ptr [r15 + 0x20], 0",
    0x3687396:"mov rsi, qword ptr [r14 + 0x58]",0x36873a0:"call 0x36c7f70",
    0x422e24a:"add r12, r12",0x422e24d:"mov edx, 3",0x422e255:"mul rdx",
    0x422e258:"cmp r12, rax",0x422e25b:"sbb rcx, rdx",0x422e25e:"setb al",
    0x3f0eb4c:"cmp qword ptr [rsp + 0x118], rax",0x3f0eb54:"jne 0x3f0eb62",
    0x3f0eb56:"mov qword ptr [rbx], 0",0x44d7dfa:"cmp dword ptr [rsp + 0x60], 1",
    0x44d7dff:"jne 0x44d7ef9",0x44d7e05:"lea rsi, [r14 + 0x80]",
    0x44d7e54:"call 0x3689fd0",0x44d7ea4:"call 0x36898b0",
    0x44d7ec1:"add r14, 0x1a0",0x44d7edd:"call 0x3ce0ac0",
    0x44d7efd:"mov word ptr [rbx], 0x1a2",
}
def decode(buf, va):
    i = next(md.disasm(buf, va), None)
    if i is None:
        return None
    if i.bytes[:2] == b"\xff\x15":
        return f"slot {va+6+int.from_bytes(i.bytes[2:6],'little',signed=True):#x}"
    return (i.mnemonic + " " + i.op_str).strip()


for va, expected in edges.items():
    i = ins[va]
    print(hex(va), i.bytes.hex(), i.mnemonic, i.op_str, expected)
    assert decode(i.bytes,va) == expected
    corrupt = bytearray(i.bytes)
    corrupt[-1] ^= 1
    assert decode(corrupt,va) != expected
print(len(edges),"instruction mutations rejected")
for path in ("bridge/Cargo.lock","bridge/src/machine.rs","bridge/tests/finalization_replay.rs"):
    print(hashlib.sha256((Path("src")/path).read_bytes()).hexdigest(),path)
