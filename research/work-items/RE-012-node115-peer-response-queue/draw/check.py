"""Check selected image spans without running target instructions."""
import re
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
import capstone

if not __debug__:
    raise SystemExit("enable assertions")
node = Path("artifacts/node/115/hl-node")
image = node.read_bytes()
digest = sha256(image).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #115", digest, sys.version.split()[0], capstone.__version__)
for cmd in (["rustc", "-V"], ["readelf", "--version"], ["uname", "-sm"]):
    print(subprocess.check_output(cmd, text=True).splitlines()[0])
frames = subprocess.check_output(["readelf", "-wf", node], text=True)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True


def span(lo, hi):
    return image[lo-4096:hi-4096]


def frame(lo, hi):
    line, = re.findall(f"^.*FDE .*pc={lo:016x}\\.\\.{hi:016x}$", frames, re.M)
    print(line, sha256(span(lo, hi)).hexdigest())


def decode(ranges):
    result = {}
    for start, end in ranges:
        for op in decoder.disasm(span(start, end), start):
            print(f"{op.address:x} {op.bytes.hex()} {op.mnemonic} {op.op_str}")
            result[op.address] = op
        assert op.address + op.size == end
    return result


def check(ops, pins):
    for addr, expected in pins.items():
        op = ops[addr]
        assert op.mnemonic+" "+op.op_str == expected, hex(addr)


def controls(ops, pins, mutations):
    check(ops, pins)
    for addr, offset in mutations:
        data = bytearray(ops[addr].bytes)
        data[offset] ^= 1
        changed, = decoder.disasm(data, addr)
        try:
            check({**ops, addr: changed}, pins)
        except AssertionError:
            print("rejected", hex(addr), changed.mnemonic, changed.op_str)
        else:
            raise AssertionError("surviving mutation")


if __name__ == "__main__":
    frame(0x2cc1120, 0x2cc971b)
    frame(0x2933eb0, 0x293413c)
    ops = decode([(0x2cc114f, 0x2cc1177), (0x2cc202b, 0x2cc2137),
                  (0x2cc48a0, 0x2cc48d1), (0x2cc490a, 0x2cc49ef),
                  (0x2cc4e3f, 0x2cc4e7d), (0x2cc6501, 0x2cc652f),
                  (0x2cc6a39, 0x2cc6a41), (0x2cc6c89, 0x2cc6d25),
                  (0x2933ebb, 0x2933ed3)])
    for op in decoder.disasm(span(0x2cc6a39, 0x2cc6d25), 0x2cc6a39):
        assert not {"r13", "r13d", "r13w", "r13b"} & {op.reg_name(r) for r in op.regs_access()[1]}
    assert op.address + op.size == 0x2cc6d25
    controls(ops, {
        0x2cc1171: "mov qword ptr [rsp], rsi",
        0x2cc202b: "mov r15, qword ptr [rsp]",
        0x2cc20a7: "lea r13, [r15 + 0xb8]",
        0x2cc2118: "mov qword ptr [r15 + 0xc8], 0",
        0x2cc2123: "mov qword ptr [r15 + 0xd0], rax",
        0x2cc2132: "jmp 0x2cc48a0",
        0x2cc48c0: "xor r14d, r14d",
        0x2cc48cf: "jmp 0x2cc490a",
        0x2cc4934: "mov rbx, qword ptr [rcx + 0xd0]",
        0x2cc493b: "cmp rbx, 2",
        0x2cc493f: "jb 0x2cc49d4",
        0x2cc4945: "dec rbx",
        0x2cc4950: "mov qword ptr [rsp + 0x140], 0",
        0x2cc495c: "mov qword ptr [rsp + 0x148], rbx",
        0x2cc4972: "call 0x2933eb0",
        0x2933ec2: "sub r13, rax",
        0x2933ece: "inc r13",
        0x2cc4977: "mov rcx, qword ptr [r13 + 0x18]",
        0x2cc497e: "jae 0x2cc6501",
        0x2cc4987: "jae 0x2cc6511",
        0x2cc498d: "mov rcx, qword ptr [r13 + 0x10]",
        0x2cc4995: "mov rsi, qword ptr [r13]",
        0x2cc49a3: "cmovb rdx, r14",
        0x2cc49b3: "cmovb rsi, r14",
        0x2cc49c0: "mov dword ptr [rdi + rcx*4], esi",
        0x2cc49c3: "mov dword ptr [rdi + rax*4], edx",
        0x2cc49c6: "sub rbx, 1",
        0x2cc49ca: "ja 0x2cc4950",
        0x2cc49e9: "jne 0x2cc4e3f",
        0x2cc4e4b: "mov rsi, qword ptr [rbx + 0xb8]",
        0x2cc4e57: "cmovae rdi, rsi",
        0x2cc4e69: "mov qword ptr [r13 + 0x10], rsi",
        0x2cc4e6d: "dec rax",
        0x2cc4e70: "mov qword ptr [r13 + 0x18], rax",
        0x2cc4e74: "mov eax, dword ptr [rdx + rcx*4]",
        0x2cc4e77: "mov dword ptr [rbx + 0x108], eax",
        0x2cc6a39: "mov rdi, r13",
        0x2cc6a3c: "call 0x2486360",
        0x2cc6cb5: "call 0x2c7f360",
        0x2cc6ccd: "jne 0x2cc48a0",
        0x2cc6cda: "jne 0x2cc48a0",
        0x2cc6d20: "jmp 0x2cc48a0",
    }, [(a, -1) for a in (0x2cc20a7, 0x2cc493b, 0x2cc4972, 0x2cc49c0,
                           0x2cc49ca, 0x2cc4e70, 0x2cc4e77, 0x2cc6d20)])
