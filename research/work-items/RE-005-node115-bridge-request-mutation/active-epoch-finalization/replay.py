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
                   (0x36ca5b0,0x36ca93b),(0x36872c0,0x36874d1),
                   (0x36c7f70,0x36c8424),(0x422e0f0,0x422e273)]:
    marker = f"pc={start:016x}..{end:016x}"
    assert frames.count(marker) == 1
    print(marker)
    body = list(md.disasm(data[start-bias:end-bias],start))
    assert body[-1].address + body[-1].size == end
    ins.update((i.address,i) for i in body)
del frames
slots = run("readelf", "-Wr", node).splitlines()
for slot, dest in [(0x64e7a68,0x44d7b10),(0x64e6478,0x36ca5b0),(0x64e6ad0,0x3fbb2a0)]:
    row, = [s for s in slots if s.startswith(f"{slot:016x} ")]
    assert row.split()[2:] == ["R_X86_64_RELATIVE",f"{dest:x}"]
    print(row)

edges = {
    0x2c02dfd:"mov rcx, rdx",0x2c02e0a:"lea r8, [r14 + 0x3f08]",
    0x2c02e38:"slot 0x64e7a68",
    0x44d7b61:"mov rax, qword ptr [r8 + 0x58]",0x44d7b6a:"mov r12, r8",
    0x44d7b6d:"mov rsi, r8",0x44d7b70:"mov rdx, rcx",0x44d7b73:"mov rcx, rax",
    0x44d7b76:"slot 0x64e6478",0x44d7b95:"cmp eax, 0x1a2",0x44d7b9a:"jne 0x44d7cbd",
    0x36ca5bd:"mov r14, rdx",0x36ca618:"cmp rcx, qword ptr [rdx + rsi*8 + 0x220]",
    0x36ca66f:"call 0x4551810",0x36ca676:"jne 0x36ca6e1",
    0x36ca6e1:"mov word ptr [rbx], 0x9b",0x36ca6e6:"mov qword ptr [rbx + 8], 0",
    0x36ca7b5:"movdqu xmm0, xmmword ptr [rdx + 0x40]",
    0x36ca7c3:"movd xmm0, dword ptr [rdx + 0x50]",
    0x36ca7c8:"movd xmm2, dword ptr [r14 + 0x10]",
    0x36ca7dd:"cmp edi, 0xffff",0x36ca7e3:"je 0x36ca820",
    0x36ca820:"movdqu xmm0, xmmword ptr [rdx]",0x36ca838:"jmp 0x36ca796",
    0x36ca8a3:"call 0x37c5530",0x36ca8ad:"movdqu xmm0, xmmword ptr [rdx + 0x20]",
    0x36ca8bb:"movd xmm0, dword ptr [rdx + 0x30]",0x36ca8d8:"jne 0x36ca850",
    0x36ca8de:"movdqu xmm0, xmmword ptr [rax]",0x36ca8f6:"jmp 0x36ca850",
    0x36ca90a:"je 0x36ca925",0x36ca916:"movups xmmword ptr [rbx + 0x12], xmm1",
    0x36ca91a:"movups xmmword ptr [rbx + 2], xmm0",0x36ca91e:"mov word ptr [rbx], 0x1a2",
    0x36ca925:"mov word ptr [rbx], 0x2b",0x44d7df2:"mov r9, r12",
    0x44d7df5:"call 0x3f0eb10",0x3f0eb42:"call 0x368c5b0",
    0x368cdf3:"call 0x36872c0",0x368ce40:"call 0x36872c0",
    0x3687396:"mov rsi, qword ptr [r14 + 0x58]",0x36873a0:"call 0x36c7f70",
    0x36c82e4:"call 0x422e0f0",0x422e100:"call 0x4351520",
    0x422e224:"jb 0x422e263",0x422e246:"shr rcx, 0x3f",0x422e24a:"add r12, r12",
    0x422e24d:"mov edx, 3",0x422e255:"mul rdx",0x422e258:"cmp r12, rax",
    0x422e25b:"sbb rcx, rdx",0x422e25e:"setb al",0x422e263:"xor eax, eax"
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
for path in ("bridge/Cargo.toml","bridge/src/finalized_withdrawal/epoch.rs",
             "bridge/tests/epoch_finalization.rs","node115-staking/src/snapshot.rs",
             "node115-staking-weight-comparison/lib.rs","node115-validator-epoch-ring/src/lib.rs"):
    print(hashlib.sha256((Path("src")/path).read_bytes()).hexdigest(),path)
base = Path(__file__).resolve().relative_to(Path.cwd()).parent.parent
print(run("python3","-B",base/"fresh-finalization-chain/replay.py"))
