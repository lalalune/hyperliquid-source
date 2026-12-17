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
                   (0x3f0eb10,0x3f0ed7a),(0x368c5b0,0x368d379)]:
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
    0x2c02dea:"movabs rax, 0xccccccccccccccc",0x2c02df7:"jae 0x2c02f9e",
    0x2c02e11:"mov eax, dword ptr [r14 + 0x68]",0x2c02e15:"mov dword ptr [rsp + 0x108], eax",
    0x2c02e1c:"mov rax, qword ptr [r14 + 0x60]",0x2c02e20:"mov qword ptr [rsp + 0x100], rax",
    0x2c02e2d:"lea r9, [rsp + 0x100]",0x2c02e38:"slot 0x64e7a68",
    0x44d7b43:"movabs rax, 0xccccccccccccccc",0x44d7b50:"jae 0x44d7caf",
    0x44d7b5c:"mov qword ptr [rsp + 0x58], r9",0x44d7b76:"slot 0x64e6478",
    0x44d7d90:"mov word ptr [rbx], 0x94",0x44d7df5:"call 0x3f0eb10",
    0x3f0eb42:"call 0x368c5b0",0x44d7dff:"jne 0x44d7ef9",
    0x44d7e54:"call 0x3689fd0",0x44d7ea4:"call 0x36898b0",
    0x44d7ed8:"mov rcx, qword ptr [rsp + 0x58]",0x44d7edd:"call 0x3ce0ac0",
    0x44d7eef:"movups xmmword ptr [rbx + 3], xmm0",0x44d7ef3:"mov byte ptr [rbx + 2], 1",
    0x44d7ef9:"mov byte ptr [rbx + 2], 0",0x44d7efd:"mov word ptr [rbx], 0x1a2",
    0x2c02e5c:"cmp ecx, 0x1a2",0x2c02e62:"jne 0x2c02fa9",0x2c02e68:"cmp al, 1",
    0x2c02e6a:"jne 0x2c02f97",0x2c02e78:"je 0x2c03022",0x2c02f91:"slot 0x64e6ad0",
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
base = Path(__file__).resolve().relative_to(Path.cwd()).parent.parent
for sibling in ("finalized-vote-decision","finalized-withdrawal-ledger-event"):
    print(run("python3","-B",base/sibling/"verify.py"))
for name in ("Cargo.lock","src/finalized_withdrawal.rs","src/state.rs",
             "src/raw_signature_tracker.rs","tests/fresh_finalization.rs",
             "../node115-bridge-request-mutation/lib.rs"):
    path = Path("src/bridge") / name
    print(hashlib.sha256(path.read_bytes()).hexdigest(),path)
for profile in ([],["--release"]):
    output = run("cargo","+1.95.0","test","--offline","--locked","--manifest-path",
                 "src/bridge/Cargo.toml",*profile,"--","--test-threads=1")
    print(output.rstrip())
    summaries = [s for s in output.splitlines() if s.startswith("test result: ok.")]
    print("passed",sum(int(s.split()[3]) for s in summaries))
