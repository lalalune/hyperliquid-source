# SPDX-License-Identifier: MIT
"""Static path comparison. Only the independently compiled Rust model runs."""
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



if not __debug__:
    raise RuntimeError("assertions required")
root = Path(__file__).parent
node = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-008 #3926 node115", digest, "python3", (root/"replay.py").relative_to(Path.cwd()))
elf = ELFFile(node.open("rb"))
section = elf.get_section_by_name(".text")
code = section.data()
slots = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
         if r["r_info_type"] == 8}
bounds = {0x5a7f6f0: 0x5a8024b, 0x58193b0: 0x581958e, 0x5ce91b0: 0x5ce94b1,
          0x5ce5310: 0x5ce56ec, 0x5bb59d0: 0x5bb606d, 0x5bb5650: 0x5bb59c5}
fde = {int(r["start_va"], 16): r for r in csv.DictReader(
    open("work/index/node-115-fde.tsv"), delimiter="\t")}
windows = {w["start"]: w for w in json.load(open("research/catalogue/byte-coverage.json"), object_pairs_hook=_strict_object_pairs_265_0004)["windows"]
           if w["start"] in bounds}
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def decode(patch=None, bit=1):
    ins = {}
    for a, b in bounds.items():
        off = a - section["sh_addr"]
        data = bytearray(code[off:off+b-a])
        if patch is None:
            assert int(fde[a]["end_va"], 16) == b and fde[a]["section"] == ".text"
            w = windows.get(a)
            if w:
                assert w["end"] == b and hashlib.sha256(data).hexdigest() == w["target_body_sha256"]
            print(hex(a), hex(b), fde[a]["fde_va"], w["id"] if w else "caller")
        elif a <= patch < b:
            data[patch-a] ^= bit
        for i in md.disasm(bytes(data), a):
            ins[i.address] = i
        assert i.address + i.size == b
    return ins


def target(i):
    op = i.operands[0]
    return op.imm if op.type == 2 else slots[i.address + i.size + op.mem.disp]


calls = {0x5a7f905: 0x58193b0, 0x5a7f94c: 0x58193b0, 0x5a7f936: 0x5ce91b0,
         0x5a8005d: 0x5bb59d0, 0x5a800f0: 0x5bb59d0, 0x5a7f9a6: 0x5ce5310,
         0x5a7f9f0: 0x5ce5310, 0x5ce5542: 0x5bb5650}
events = {0x58193b0: "pop", 0x5ce91b0: "register", 0x5bb59d0: "lock_slow",
          0x5ce5310: "release", 0x5bb5650: "unlock_slow"}
marks = {
    0x5ce53f8: ("assign", "lock cmpxchg qword ptr [rdx + 0x20], r8"),
    0x5ce5436: ("unlink", "mov qword ptr [rdx + 0x18], 0"),
    0x5ce5440: ("last", "mov qword ptr [rbx + 8], 0"),
    0x5ce5459: ("take", "mov qword ptr [rcx], 0"),
    0x5ce547c: ("buffer", "movups xmmword ptr [rsp + rdi + 0x30], xmm0"),
    0x5ce54c4: ("credit", "lock xadd qword ptr [r14 + 0x20], rcx"),
    0x5ce54e9: ("unlock", "lock cmpxchg byte ptr [rbx], cl"),
    0x5ce53a4: ("unlock", "lock cmpxchg byte ptr [rbx], cl"),
    0x5ce5538: ("wake", "call qword ptr [rax + 8]"),
    0x5a7fa18: ("publish", "mov dword ptr [rbx + 0x178], ebp"),
}
for a in (0x5a7f98b, 0x5a7f9d5):
    marks[a] = ("try", "lock cmpxchg byte ptr [r12 + 0x1c0], cl")


def check(ins):
    def sequence(a, expected):
        for s in expected.split(";"):
            i = ins[a]
            assert i.mnemonic + " " + i.op_str == s, (hex(a), i.mnemonic, i.op_str, s)
            a += i.size
    for a, dest in calls.items():
        assert ins[a].mnemonic == "call" and target(ins[a]) == dest, hex(a)
    for a, (_, s) in marks.items():
        sequence(a, s)
    sequence(0x5a7f90a, "mov ebp, dword ptr [rsp + 0x18];cmp ebp, 0x3b9aca00;je 0x5a7f9ad;cmp ebp, 0x3b9aca01;jne 0x5a7f9b3")
    sequence(0x5a7f951, "mov ebp, dword ptr [rsp + 0x18];cmp ebp, 0x3b9aca00;je 0x5a7f9ad;cmp ebp, 0x3b9aca01;je 0x5a7ff0e")
    sequence(0x5a7f926, "lea rdi, [r12 + 0x100]")
    sequence(0x5ce54d9, "mov qword ptr [rsp + 8], 0")
    sequence(0x5ce54a3, "mov rax, qword ptr [rsp + 8];test rax, rax")
    sequence(0x5ce54e5, "mov al, 1;xor ecx, ecx")
    sequence(0x5ce53a0, "mov al, 1;xor ecx, ecx")
    sequence(0x5ce5515, "lea r15, [rsp + 0x30]")
    for a in (0x5a7f97f, 0x5a7f9c9):
        sequence(a, "lea r15, [r12 + 0x1c0];mov cl, 1;xor eax, eax")
    for a in (0x5a7f99b, 0x5a7f9e5):
        sequence(a, "mov esi, 1;mov rdi, r15;mov rdx, r15")
    for a in (0x5a80055, 0x5a800e8):
        sequence(a, "mov rdi, r15;mov edx, 0x3b9aca00")
    sequence(0x5bb5a1f, "cmp ebp, 0x3b9aca00;setne byte ptr [rsp + 3]")
    sequence(0x5ce5321, "mov rbx, rdx;mov qword ptr [rsp + 8], rsi")
    sequence(0x5ce533e, "mov r14, rdi")
    sequence(0x5ce53c6, "mov rdx, qword ptr [rbx + 0x10];test rdx, rdx")
    sequence(0x5ce53d3, "mov rax, qword ptr [rdx + 0x20]")
    sequence(0x5ce53e0, "mov rcx, rax;mov rsi, qword ptr [rsp + 8];cmp rsi, rax;mov rdi, rax;cmovb rdi, rsi;mov r8, rax;sub r8, rdi")
    sequence(0x5ce5400, "mov rax, qword ptr [rsp + 8];sub rax, rdi")
    sequence(0x5ce540e, "mov qword ptr [rsp + 8], rax;cmp rcx, rsi")
    sequence(0x5ce5429, "mov rdx, qword ptr [rcx + 0x10];mov qword ptr [rbx + 0x10], rdx;test rdx, rdx")
    sequence(0x5ce5448, "lea rdx, [rcx + 0x10];xorps xmm0, xmm0;movups xmmword ptr [rdx], xmm0;movups xmm0, xmmword ptr [rcx];cmp qword ptr [rcx], 0")
    sequence(0x5ce54c0, "lea rcx, [rax + rax]")
    sequence(0x5ce553d, "mov rdi, rbx;xor esi, esi")
    sequence(0x5ce5529, "mov rax, qword ptr [r15];mov rdi, qword ptr [r15 + 8];add r15, 0x10;add r13, -0x10")


ins = decode()
check(ins)
for a in sorted(calls):
    print(hex(a), ins[a].bytes.hex(), "->", hex(target(ins[a])))


def path(graph, retry, busy, parked, queue, mask):
    # Select CFG successors by unsigned comparison relations. No CPU or memory image.
    pc = 0x5a7f905
    left = graph[0x5a7f99b].operands[1].imm
    index = buffered = sent = 0
    trace = []
    for _ in range(500):
        i = graph[pc]
        nxt = pc + i.size
        if pc in marks:
            trace.append(marks[pc][0])
        if pc == 0x5a7fa18:
            return ",".join(trace)
        if pc == 0x5ce54d9:
            left = 0
        if pc == 0x5ce53d3:
            need = int(queue[index])
            before = left
        if pc == 0x5ce5405:
            left -= min(need, before)
        if pc == 0x5ce5459:
            has_callback = (mask >> index) & 1
            index += 1
        if pc == 0x5ce547c:
            buffered += 1
        if pc == 0x5ce5538:
            sent += 1
        elif i.mnemonic == "call":
            dest = target(i)
            trace.append(events[dest])
            if dest == 0x5ce5310:
                resume = nxt
                nxt = dest
        elif i.mnemonic == "ret":
            nxt = resume
        elif i.mnemonic == "jmp":
            nxt = target(i)
        elif i.mnemonic.startswith("j"):
            # Fixed facts: non-null guard, small queue, successful waiter CAS,
            # bounded free count, no overflow. First result is item or empty.
            relation = {
                0x5a7f914: 1 if retry else -1, 0x5a7f920: 0 if retry else -1,
                0x5a7f95b: -1, 0x5a7f963: -1, 0x5a7f995: busy, 0x5a7f9df: busy,
                0x5ce5338: 1, 0x5ce5364: 1, 0x5ce5381: -1,
                0x5ce53cd: len(queue)-index, 0x5ce53fe: 0,
                0x5ce5408: left, 0x5ce5423: 1, 0x5ce5434: len(queue)-index-1,
                0x5ce5472: -1, 0x5ce548d: -1, 0x5ce53c4: buffered-32,
                0x5ce54ab: left, 0x5ce54ba: -1, 0x5ce54d3: -1,
                0x5ce5397: 1, 0x5ce53a8: parked, 0x5ce54ed: parked,
                0x5ce5523: sent-buffered, 0x5ce535b: left, 0x5ce5584: 0,
            }
            if pc == 0x5ce5416:
                delta = need-before
            elif pc == 0x5ce5468:
                delta = has_callback
            else:
                delta = relation[pc]
            if {"je": delta == 0, "jne": delta != 0, "jb": delta < 0,
                "ja": delta > 0, "jae": delta >= 0}[i.mnemonic]:
                nxt = target(i)
        pc = nxt
    raise AssertionError("no join")


with tempfile.TemporaryDirectory(dir="work") as tmp:
    exe = Path(tmp)/"permit"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", root/"permit.rs", "-o", exe], check=True)
    rows = subprocess.check_output([exe], text=True).splitlines()
assert len(set(rows)) == 232
for row in rows:
    r, b, p, q, m, expected = row.split(" ")
    args = (int(r), int(b), int(p), q, int(m))
    actual = path(ins, *args)
    assert actual == expected, (args, actual, expected)
    if args in [(0, 0, 0, "", 0), (1, 1, 1, "01", 3), (0, 1, 0, "2", 1),
                (1, 0, 1, "11", 3), (0, 0, 1, "1", 0)]:
        print(args, "CFG=Rust", actual)
print("equal event traces", len(rows))
for patch in [0x5a7f9a7, 0x5a7f9f1, 0x5a8005f, 0x5a800ec, 0x5a7f9de,
              0x5ce53c9, 0x5ce53fd, 0x5ce54c9, 0x5ce553a, 0x5ce5544]:
    try:
        check(decode(patch))
    except (AssertionError, KeyError) as error:
        print("rejected", hex(patch), str(error))
    else:
        raise AssertionError(hex(patch))
# JA -> JAE changes equal need from completed to still linked.
bad = decode(0x5ce5417, 4)
print("branch mutant", bad[0x5ce5416].mnemonic)
assert bad[0x5ce5416].mnemonic == "jae"
case = (0, 0, 0, "1", 1)
assert path(bad, *case) != path(ins, *case)
print("rejected equality branch", path(bad, *case), "vs", path(ins, *case))
