"""Static caller data flow. Only the separately built Rust tests execute."""
import re
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

import capstone

if not __debug__:
    raise SystemExit("requires assertions")
node = Path("artifacts/node/115/hl-node")
image = node.read_bytes()
packet = Path(__file__).resolve().parent
sha = sha256(image).hexdigest()
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #115", sha, "Python", sys.version.split()[0], "Capstone", capstone.__version__)
print(subprocess.check_output(["rustc", "-V"], text=True).strip())
for file in ["lib.rs", "selection.rs", "tests/dispatch.rs"]:
    print(file, sha256((Path("src/node115-peer-queue")/file).read_bytes()).hexdigest())
frames = subprocess.check_output(["readelf", "-wf", node], text=True)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True


def read(va, end):
    return image[va-4096:end-4096]


for lo, hi, family in [(0x2cc1120, 0x2cc971b, None), (0x5acbae0, 0x5acbde6, "selection"),
                       (0x2486360, 0x2486782, "append-link")]:
    line, = re.findall(f"^.*FDE .*pc={lo:016x}\\.\\.{hi:016x}$", frames, re.M)
    body = read(lo, hi)
    print(line, sha256(body).hexdigest())
    if family:
        assert bytes.fromhex((packet.parent/family/"linked.hex").read_text(encoding="utf-8")) == body

# The branch predicates and def-use edges below are decoded from the caller.
spans = [(0x2cc6451, 0x2cc6470), (0x2cc65c4, 0x2cc669b), (0x2cc6902, 0x2cc6935),
         (0x2cc6979, 0x2cc6a41), (0x2cc6bfe, 0x2cc6c4b), (0x2cc7679, 0x2cc76c5)]
ins = {}
for start, end in spans:
    for op in decoder.disasm(read(start, end), start):
        ins[op.address] = op
        print(f"{op.address:x} {op.bytes.hex()} {op.mnemonic} {op.op_str}")
    assert op.address + op.size == end


def verify(d):
    def require(addr, text):
        op = d[addr]
        assert op.mnemonic+" "+op.op_str == text

    def slot(addr, target):
        op = d[addr]
        mem = op.operands[0].mem
        assert op.mnemonic == "call" and op.reg_name(mem.base) == "rip"
        assert addr + op.size + mem.disp == target

    require(0x2cc6463, "mov rbx, qword ptr [rsp + 0x7f0]")
    require(0x2cc646b, "jmp 0x2cc65c4")
    # The response count survives the straight-line copy into the local set.
    for addr, op in d.items():
        if 0x2cc65c4 <= addr < 0x2cc666a:
            assert not ({"rbx", "ebx", "bx", "bl", "bh"} & {op.reg_name(r) for r in op.regs_access()[1]})
    require(0x2cc666a, "mov qword ptr [rsp + 0xed8], rbx")
    require(0x2cc667f, "jne 0x2cc6902")
    require(0x2cc668d, "cmove rbx, r14")
    require(0x2cc690e, "test rbx, rbx")
    require(0x2cc6925, "mov rax, rbx")
    require(0x2cc6979, "add rbx, rbp")
    require(0x2cc69e8, "mov qword ptr [rsp + 0x180], rbx")
    require(0x2cc69f0, "lea r14, [rsp + 0x16b0]")
    require(0x2cc69f8, "lea rsi, [rsp + 0x140]")
    require(0x2cc6a00, "mov rdi, r14")
    require(0x2cc6a03, "call 0x5acbae0")
    require(0x2cc6a10, "jne 0x2cc7679")
    slot(0x2cc76ba, 0x64df9f0)
    require(0x2cc76c0, "jmp 0x2cc6a16")
    require(0x2cc6a16, "cmp qword ptr [rsp + 0xed8], 0")
    require(0x2cc6a1f, "je 0x2cc6c2a")
    require(0x2cc6a25, "mov rsi, qword ptr [rsp + 0x16b8]")
    require(0x2cc6a2d, "mov rax, qword ptr [rsp + 0x16c0]")
    require(0x2cc6a35, "lea rdx, [rsi + rax*4]")
    require(0x2cc6a39, "mov rdi, r13")
    require(0x2cc6a3c, "call 0x2486360")
    require(0x2cc6c2a, "mov rsi, qword ptr [rsp + 0x16b0]")
    require(0x2cc6c32, "test rsi, rsi")
    require(0x2cc6c35, "je 0x2cc6c4b")
    require(0x2cc6c37, "mov rdi, qword ptr [rsp + 0x16b8]")
    require(0x2cc6c3f, "shl rsi, 2")
    slot(0x2cc6c45, 0x64df4a0)


verify(ins)
for addr, offset, mask in [(0x2cc6a16, 4, 8), (0x2cc6a1f, 1, 1), (0x2cc6a35, 3, 64),
                           (0x2cc6a3c, 1, 1), (0x2cc6c2a, 4, 0x70), (0x2cc76c0, 1, 1)]:
    altered = bytearray(ins[addr].bytes)
    if addr == 0x2cc6a16:
        altered[4:8] = (0x16c0).to_bytes(4, "little")
    else:
        altered[offset] ^= mask
    op, = decoder.disasm(altered, addr)
    try:
        verify({**ins, addr: op})
    except AssertionError:
        print("rejected", hex(addr), op.mnemonic, op.op_str)
    else:
        raise AssertionError("surviving mutation")
