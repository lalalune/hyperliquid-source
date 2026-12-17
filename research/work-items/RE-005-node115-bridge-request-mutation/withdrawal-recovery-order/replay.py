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
for start, end in [(0x44d7210,0x44d7860),(0x36ca5b0,0x36ca93b)]:
    marker = f"pc={start:016x}..{end:016x}"
    assert frames.count(marker) == 1
    print(marker)
    body = list(md.disasm(data[start-bias:end-bias],start))
    assert body[-1].address + body[-1].size == end
    ins.update((i.address,i) for i in body)
del frames
slots = run("readelf", "-Wr", node).splitlines()
for slot, dest in [(0x64e0ad8,0x1536a90),(0x64e6478,0x36ca5b0)]:
    row, = [s for s in slots if s.startswith(f"{slot:016x} ")]
    assert row.split()[2:] == ["R_X86_64_RELATIVE",f"{dest:x}"]
    print(row)

edges = {
    0x44d7221:"mov r15, rcx",0x44d7270:"movabs rcx, 0xccccccccccccccc",
    0x44d727a:"cmp r13, rcx",0x44d727d:"jae 0x44d730e",
    0x44d730e:"mov word ptr [rbx], 0x154",0x44d73c1:"slot 0x64e0ad8",
    0x44d73c7:"cmp byte ptr [rsp + 0x70], 1",0x44d73cc:"jne 0x44d740e",
    0x44d73d3:"mov word ptr [rbx], 0x7e",0x44d745c:"pcmpeqb xmm1, xmm0",
    0x44d7469:"movd xmm2, dword ptr [r15 + 0x10]",0x44d746f:"pcmpeqb xmm2, xmm0",
    0x44d7473:"pand xmm2, xmm1",0x44d7477:"pmovmskb eax, xmm2",
    0x44d747b:"cmp eax, 0xffff",0x44d7480:"je 0x44d748c",
    0x44d7482:"mov word ptr [rbx], 0x12e",0x44d7487:"jmp 0x44d73dc",
    0x44d748c:"mov rsi, r12",0x44d748f:"mov rcx, qword ptr [r12 + 0x58]",
    0x44d7497:"mov rdx, r15",0x44d749a:"slot 0x64e6478",
    0x44d74be:"cmp eax, 0x1a2",0x44d74c3:"jne 0x44d75d9",
    0x36ca925:"mov word ptr [rbx], 0x2b",0x44d75ac:"call 0x35be450",
    0x44d76aa:"call 0x35be980",0x44d7765:"call 0x368acd0",
}
def decode(buf, va):
    i = next(md.disasm(buf, va), None)
    if i is None:
        return None
    if i.bytes[:2] == b"\xff\x15":
        return f"slot {va+6+int.from_bytes(i.bytes[2:6],'little',signed=True):#x}"
    return i.mnemonic + " " + i.op_str


for va, expected in edges.items():
    i = ins[va]
    print(hex(va), i.bytes.hex(), i.mnemonic, i.op_str, expected)
    assert decode(i.bytes,va) == expected
    corrupt = bytearray(i.bytes)
    corrupt[-1] ^= 1
    assert decode(corrupt,va) != expected
print(len(edges),"instruction mutations rejected")
for path in ("bridge/Cargo.lock","bridge/src/machine.rs","bridge/tests/withdrawal_signing.rs"):
    print(hashlib.sha256((Path("src")/path).read_bytes()).hexdigest(),path)
