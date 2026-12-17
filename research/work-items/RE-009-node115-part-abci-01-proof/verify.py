"""Run at repository root. Only the rebuilt Rust tests are executed."""
import csv
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-009 #3923 node115", digest)
print(sys.version.split()[0], "capstone", capstone.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(target.open("rb"))
segments = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]


def read(va, n):
    s, = [s for s in segments if s["p_vaddr"] <= va and va+n <= s["p_vaddr"]+s["p_filesz"]]
    elf.stream.seek(s["p_offset"] + va - s["p_vaddr"])
    return elf.stream.read(n)


slots = {0x64e7468: 0x595aff0, 0x64e0a98: 0x1689420,
         0x64b6818: 0x9383c5, 0x64dfc28: 0x1457050}
found = {}
for addr, info, value in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
    if addr in slots:
        assert info == 8
        found[addr] = value
        print("RELATIVE", hex(addr), hex(value))
assert slots == found
assert read(slots[0x64b6818], 13) == b"node_metadata" and read(0x64b6820, 8) == struct.pack("<Q", 13)

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
wanted = {0x595aff0, 0x2af0660, 0x2cbbbe0, 0x1689420}
bodies = {}
with open("work/index/node-115-fde.tsv") as f:
    for row in csv.DictReader(f, delimiter="\t"):
        start = int(row["start_va"], 16)
        if start not in wanted:
            continue
        at = int(row["fde_va"], 16)
        delta, size = struct.unpack("<iI", read(at+8, 8))
        assert at+8+delta == start and start+size == int(row["end_va"], 16)
        body = read(start, size)
        ins = {a: (n, m, op) for a, n, m, op in md.disasm_lite(body, start)}
        assert sum(i[0] for i in ins.values()) == size
        bodies[start] = ins
        print("FDE", hex(at), hex(start), size, len(ins), hashlib.sha256(body).hexdigest())
assert bodies.keys() == wanted


def show(ins, lo, hi):
    for a, (n, m, op) in ins.items():
        if lo <= a <= hi:
            print(f"{a:x} {read(a,n).hex()} {m} {op}".rstrip())


def rip(ins, a):
    n, _, op = ins[a]
    assert "[rip " in op
    return a+n+int(op.split("[rip ")[1].split("]")[0].replace(" ", ""), 16)


for start, call, branch, error, prefix in [
    (0x2af0660, 0x2af07ba, 0x2af07c7, 0x2af3815, 0x2af383c),
    (0x2cbbbe0, 0x2cbc535, 0x2cbc53e, 0x2cbee73, 0x2cbee9a),
]:
    ins = bodies[start]
    show(ins, call-16, branch+14)
    show(ins, error, prefix)
    assert ins[call-8][1:] == ("mov", "rsi, qword ptr [r14 + 0x18]")
    assert ins[call-4][1:] == ("movzx", "edi, byte ptr [rbx + 0x22]")
    assert ins[call][1] == "call" and rip(ins, call) == 0x64e7468
    assert ins[call+6][1:] == ("test", "rax, rax")
    assert ins[branch][1:] == ("jne", hex(error)) and branch+6 in ins
    assert rip(ins, prefix) == 0x43bcbc and rip(ins, prefix-15) == 0x64dfc28

ins = bodies[0x595aff0]
show(ins, 0x595affb, 0x595b060)
show(ins, 0x595b0d4, 0x595b164)
assert rip(ins, 0x595b000) == 0x64b6818
assert rip(ins, 0x595b11a) == 0x64e0a98
assert rip(ins, 0x595b135) == 0x431d79
for a, (_, m, op) in ins.items():
    if m.startswith("j"):
        assert int(op, 16) in ins

# Check decoded operands independently of the artifact digest, including
# fall-through on equality, bypass edges, and both argument pointers.
def check(body):
    code = {a: (m+" "+op).strip() for a, _, m, op in md.disasm_lite(body, 0x595aff0)}
    for address, expected in [
        (0x595affb, "mov rbx, rsi"), (0x595affe, "mov ebp, edi"),
        (0x595b033, "call 0x50db530"), (0x595b055, "mov r14, qword ptr [rsp + 0x18]"),
        (0x595b05d, "neg rcx"), (0x595b060, "jo 0x595b156"),
        (0x595b0d4, "movzx edx, bpl"), (0x595b0e5, "xor ecx, ecx"),
        (0x595b0e7, "call 0x50d9c50"), (0x595b0ec, "cmp dword ptr [rsp + 0x10], 1"),
        (0x595b0f1, "jne 0x595b0fa"), (0x595b0f3, "mov r14, qword ptr [rsp + 0x18]"),
        (0x595b0f8, "jmp 0x595b149"), (0x595b0fa, "mov rax, qword ptr [rsp + 0x40]"),
        (0x595b0ff, "mov qword ptr [rsp], rbx"), (0x595b103, "mov qword ptr [rsp + 8], rax"),
        (0x595b108, "cmp rbx, rax"), (0x595b10b, "jne 0x595b112"),
        (0x595b10d, "xor r14d, r14d"), (0x595b110, "jmp 0x595b149"),
        (0x595b112, "mov rax, rsp"), (0x595b115, "mov qword ptr [rsp + 0x10], rax"),
        (0x595b121, "mov qword ptr [rsp + 0x18], rax"),
        (0x595b126, "lea rcx, [rsp + 8]"), (0x595b12b, "mov qword ptr [rsp + 0x20], rcx"),
        (0x595b130, "mov qword ptr [rsp + 0x28], rax"),
        (0x595b141, "call 0x5966e00"), (0x595b146, "mov r14, rax"),
        (0x595b151, "call 0x5955f30"), (0x595b156, "mov rax, r14"),
    ]:
        assert code[address] == expected, hex(address)


body = read(0x595aff0, 432)
check(body)
for va, replacement, site in [(0x595b10b, 0x74, 0x595b10b), (0x595b12a, 0, 0x595b126)]:
    corrupt = bytearray(body)
    corrupt[va-0x595aff0] = replacement
    try:
        check(bytes(corrupt))
    except AssertionError as exc:
        assert str(exc) == hex(site)
        print("rejected", hex(va), "at", exc)
    else:
        raise AssertionError("accepted corrupt instruction")

fmt = bodies[0x1689420]
show(fmt, 0x1689429, 0x1689442)
assert fmt[0x1689429][1:] == ("mov", "r8, qword ptr [rdi]")
assert fmt[0x1689442][1] == "jb" and fmt[0x1689466][1] == "mul"
assert read(rip(fmt, 0x1689431), 200) == "".join(f"{i:02}" for i in range(100)).encode()


def template(at, count):
    parts = []
    for _ in range(count):
        n = read(at, 1)[0]
        parts.append(read(at+1, n).decode())
        assert read(at+n+1, 1) == b"\xc0"
        at += n+2
    assert read(at, 1) == b"\0"
    return parts


prefix, = template(0x43bcbc, 1)
first, second = template(0x431d79, 2)
expected = ["read-error "+prefix+"read", "resolve-error "+prefix+"resolve"]
maximum = (1 << 64)-1
for state, resolved in [(0, 0), (maximum, maximum), (0, maximum), (1 << 63, 0)]:
    outcome = "ok" if state == resolved else f"{prefix}{first}{state}{second}{resolved}"
    expected.append(f"version {state} {resolved} {outcome}")
cmd = "cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-abci/Cargo.toml --test startup_hardfork -- --nocapture"
print(cmd)
result = subprocess.check_output(cmd.split(), text=True)
actual = [line for line in result.splitlines() if line.startswith(("read-error ", "resolve-error ", "version "))]
print(*actual, sep="\n")
assert actual == expected
print("PASS 6/6 cases, 2/2 corruptions rejected")
