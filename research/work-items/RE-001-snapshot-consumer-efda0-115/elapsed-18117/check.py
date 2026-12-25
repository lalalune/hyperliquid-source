"""Static RE-001 #18117 replay. Run from repository root with Python 3."""
import hashlib
import itertools
import platform
import subprocess
from pathlib import Path

import capstone

NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HELPER = 0x5eee580
MASK = (1 << 64) - 1


def require(ok, what):
    if not ok:
        raise ValueError(what)


def extract(ranges):
    binary = NODE.read_bytes()
    require(hashlib.sha256(binary).hexdigest() == SHA, "node digest")
    print("RE-001 #18117", NODE, SHA)
    print("Python", platform.python_version(), "Capstone", capstone.__version__,
          subprocess.check_output(["readelf", "--version"], text=True).splitlines()[0])
    sections = subprocess.check_output(["readelf", "-WS", NODE], text=True)
    for line in sections.splitlines():
        if " .text " in line:
            print(line)
            addr, offset, size = (int(x, 16) for x in line.split()[3:6])
    bodies = {}
    with subprocess.Popen(["readelf", "-wf", NODE], stdout=subprocess.PIPE, text=True) as proc:
        for line in proc.stdout:
            if " FDE " not in line or " pc=" not in line:
                continue
            a, b = (int(x, 16) for x in line.split(" pc=")[1].split()[0].split(".."))
            if a in ranges:
                require(a not in bodies and b == ranges[a] and addr <= a < b <= addr + size,
                        "FDE extent")
                print(line.strip())
                bodies[a] = binary[offset+a-addr:offset+b-addr]
                print("body", hex(a), b-a, hashlib.sha256(bodies[a]).hexdigest())
        require(proc.wait() == 0 and bodies.keys() == ranges.keys(), "FDE lookup")
    return bodies


def decode(body, start):
    ins = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(body, start))
    require(sum(i.size for i in ins) == len(body), "incomplete decode")
    return ins


def show(ins):
    for i in ins:
        print(hex(i.address), i.bytes.hex(), (i.mnemonic + " " + i.op_str).rstrip())


def trace(body):
    ins = decode(body, HELPER)
    require([i.mnemonic for i in ins] == [
        "endbr64", "mov", "mov", "mov", "sub", "cmp", "mov", "cmovae", "ret"
    ], "condition or opcode")
    require([i.op_str for i in ins[1:-1]] == [
        "rdx, qword ptr [rdi + 0x130]", "rcx, qword ptr [rdi + 0x128]",
        "rax, rdx", "rax, rcx", "rcx, rdx", "edx, 0", "rax, rdx"
    ], "operand")
    return ins


def evaluate(ins, last, prev):
    memory = {0x130: last, 0x128: prev}
    regs = {}
    for i in ins[1:-1]:
        dst, src = i.op_str.split(", ")
        if i.mnemonic == "mov":
            if dst == "edx":
                regs["rdx"] = int(src) & 0xffffffff
            elif "[" in src:
                regs[dst] = memory[int(src.split("+ ")[1][:-1], 16)]
            else:
                regs[dst] = regs[src]
        elif i.mnemonic == "sub":
            regs[dst] = (regs[dst] - regs[src]) & MASK
        elif i.mnemonic == "cmp":
            carry = regs[dst] < regs[src]
        elif i.mnemonic == "cmovae" and not carry:
            regs[dst] = regs[src]
    return int(carry), regs["rax"]


if __name__ == "__main__":
    body = extract({HELPER: HELPER + 37})[HELPER]
    ins = trace(body)
    show(ins)
    for offset, replacement in [(34, 0x42), (28, 1), (26, 0xca), (7, 0x28)]:
        bad = bytearray(body)
        bad[offset] = replacement
        try:
            trace(bytes(bad))
        except ValueError as error:
            print("rejected", hex(HELPER + offset), hex(replacement), error)
        else:
            raise ValueError("accepted corruption")
    inputs = [0, 1, 30, 50, 100, 10**9, 1500000000, 2**63-1, 2**63, MASK]
    old_bad = 0
    print("last prev CF rax historical corrected")
    for last, prev in itertools.product(inputs, repeat=2):
        cf, got = evaluate(ins, last, prev)
        historical = last - prev if prev < last else last
        corrected = max(last - prev, 0)
        require(got == corrected, "unsigned saturation")
        old_bad += historical != got
        print(last, prev, cf, got, historical, corrected)
    print("pairs", len(inputs)**2, "historical mismatches", old_bad, "corrected mismatches", 0)
