"""Static #115 reset decision and live Rust queue probe. Run from repo root."""
import hashlib
import platform
import re
import subprocess
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

target = Path("artifacts/node/115/hl-node")
src = Path("src/node115-owned-frame-send")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
print(platform.machine(), platform.python_version(), capstone.__version__)
for cmd in ["rustc +1.95.0 -V", "readelf --version"]:
    print(subprocess.check_output(cmd.split(), text=True).splitlines()[0])
for path in [target, src/"lib.rs", src/"tests/reset.rs", src/"Cargo.lock"]:
    with path.open("rb") as f:
        sha = hashlib.file_digest(f, "sha256").hexdigest()
    print(sha, path)
    if path == target:
        assert sha == digest

bounds = [(0x5ceae80, 0x5ceafc8), (0x5cea7c0, 0x5ceaa17),
          (0x5cf6510, 0x5cf6876), (0x5cf6880, 0x5cf69bf)]
with subprocess.Popen(["readelf", "-wf", target], stdout=subprocess.PIPE, text=True) as proc:
    found = {line.split("pc=")[1].strip() for line in proc.stdout
             if " FDE " in line and "pc=0000000005c" in line}
    assert proc.wait() == 0
ins = {}
with target.open("rb") as f:
    section = ELFFile(f).get_section_by_name(".text")
    for start, end in bounds:
        assert f"{start:016x}..{end:016x}" in found
        assert section["sh_addr"] <= start < end <= section["sh_addr"] + section["sh_size"]
        f.seek(start - section["sh_addr"] + section["sh_offset"])
        body = f.read(end - start)
        decoded = list(md.disasm(body, start))
        assert sum(i.size for i in decoded) == end - start
        print("FDE", hex(start), hex(end), len(decoded), hashlib.sha256(body).hexdigest())
        ins.update((i.address, i) for i in decoded)
        if start == bounds[0][0]:
            for i in decoded:
                if i.group(capstone.CS_GRP_JUMP):
                    assert i.operands[0].imm in ins or i.operands[0].imm == 0x5cea7c0

for addr, expected in {
    0x5ceaf33: "mov rax, 0xfffffffffffffffd",
    0x5ceaf45: "lea rcx, [rbx + 0x10]",
    0x5ceaf49: "mov rax, qword ptr [rbx + 0x28]",
    0x5ceaf50: "cmp rax, rdx",
    0x5ceaf53: "ja 0x5ceaf63",
    0x5ceaf55: "lock cmpxchg qword ptr [rbx + 0x28], rdx",
    0x5ceaf5b: "jne 0x5ceaf50",
    0x5ceaf62: "ret",
    0x5ceaf83: "je 0x5ceaf96",
    0x5ceaf91: "jmp 0x5cea7c0",
    0x5cea7c8: "mov r14, rcx",
    0x5cea7cb: "mov r12, rdx",
    0x5cea7f0: "mov rax, qword ptr [r14 + 0x10]",
    0x5cea881: "movzx eax, byte ptr [rbx + 0x30]",
    0x5cea8c1: "mov qword ptr [r14 + 0x18], r12",
    0x5cea8c5: "mov qword ptr [r14 + 0x10], r12",
    0x5cea8d0: "call 0x5cf6880",
    0x5cea972: "dec rax",
    0x5cea975: "cmp rax, r14",
    0x5cea978: "jb 0x5cea982",
    0x5cea97d: "call 0x5ce09a0",
    0x5cf663d: "mov rax, qword ptr [r10 + 0x18]",
    0x5cf665a: "cmp rax, r8",
    0x5cf665d: "ja 0x5cf66b0",
    0x5cf66b0: "mov qword ptr [r10 + 0x10], rax",
}.items():
    i = ins[addr]
    line = (i.mnemonic + " " + i.op_str).strip()
    print(hex(addr), i.bytes.hex(), line)
    assert line == expected

def project(branch, tick):
    # At elapsed/cache 0 with two FIFO entries at 63. First has marker 1.
    assert branch.operands[0].imm == 0x5ceaf63
    slow = {"ja": 63 > tick, "jae": 63 >= tick, "jb": 63 < tick}[branch.mnemonic]
    if slow:
        # Reinsertion of an equal deadline appends behind the other timer.
        return (1, 1 + int(tick == 63), 0, 63, 63)
    return (0, 2, 1, 63, tick)

branch = ins[0x5ceaf53]
for profile in [[], ["--release"]]:
    cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "-j2",
           "--manifest-path", str(src/"Cargo.toml"), *profile, "--test", "reset",
           "--", "--nocapture", "--test-threads=1"]
    print(" ".join(cmd))
    out = subprocess.check_output(cmd, text=True)
    print(out.strip())
    rows = [tuple(map(int, r.split())) for r in re.findall(r"route ([0-9 ]+)", out)]
    assert [r[0] for r in rows] == [62, 63, 64, 4096, 2**64-3]
    assert all(project(branch, r[0]) == r[1:] for r in rows)
    for opcode in [0x73, 0x72]:
        damaged = bytearray(branch.bytes)
        damaged[0] = opcode
        mutant, = md.disasm(bytes(damaged), branch.address)
        misses = [r[0] for r in rows if project(mutant, r[0]) != r[1:]]
        print("mutant", damaged.hex(), mutant.mnemonic, "disagreements", misses)
        assert misses
