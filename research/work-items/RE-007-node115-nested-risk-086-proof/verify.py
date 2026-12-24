"""Static node #115 position iterator to diagnostic binding. Run from repo root."""
from collections import defaultdict
import hashlib
import json
import struct
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
fold, step, owner = 0x3bebd70, 0x37c5ba0, 0x446c200
ends = {fold: 0x3bec0f2, step: 0x37c5dc4, owner: 0x4472001,
        0x41cac00: 0x41cac78, 0x44dbc30: 0x44dbcef}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
with target.open("rb") as stream:
    elf = ELFFile(stream)
    frame = elf.get_section_by_name(".eh_frame")
    section = elf.get_section_by_name(".text")
    ro = elf.get_section_by_name(".rodata")
    code, data = section.data(), ro.data()
    base, db = section["sh_addr"], ro["sh_addr"]
    # Indexed record VAs, validated against the actual pcrel sdata4 entries.
    for a, p in zip(ends, [0xe4efb8, 0x1213d5c, 0x12a4f24, 0xe7db04, 0xec2968]):
        stream.seek(frame["sh_offset"] + p - frame["sh_addr"])
        size, cie, rel, span = struct.unpack("<IIiI", stream.read(16))
        assert size >= 12 and p + 4 - cie in (0xca6ed8, 0x103d604)
        assert p + 8 + rel == a and a + span == ends[a]
        print(f"FDE {p:x} {a:x}..{a+span:x} bytes={span}")

old = Path(__file__).resolve().parent.parent / "RE-007-i3916-risk-initial-shortfall"
source = (old / "bodies.bin").read_bytes()
record = json.loads((old / "records.json").read_text())["records"][0]
assert hashlib.sha256(source).hexdigest() == record["source_body_sha256"]
fields = record["relocations"]
assert fields[0] == dict(offset=358, width=4, kind=4, addend=-4)
raw = code[fold-base:ends[fold]-base]
diff = {i for i, (x, y) in enumerate(zip(source, raw, strict=True)) if x != y}
assert diff == {r["offset"] + j for r in fields for j in range(r["width"])}
assert len(diff) == 68 and len(fields) == 17
print("fold raw differences", len(diff), "of", len(raw), "iterator field +358",
      source[358:362].hex(), "vs", raw[358:362].hex())

def decode(a, body):
    items = {pc: (n, op, args) for pc, n, op, args in md.disasm_lite(body, a)}
    last = max(items)
    assert last + items[last][0] == ends[a]
    return items

bodies = {a: code[a-base:b-base] for a, b in ends.items()}
ins = {}
for start, body in bodies.items():
    ins.update(decode(start, body))

def verify(i, rodata):
    def seq(pc, pattern):
        for expected in pattern.split("|"):
            n, op, args = i[pc]
            actual = op + " " + args
            assert actual == expected, (hex(pc), expected, actual)
            pc += n
        return pc

    def rip(pc, reg):
        n, op, args = i[pc]
        assert op == "lea" and args.startswith(reg + ", [rip ")
        return pc + n + int(args.split("rip ")[1][:-1].replace(" ", ""), 0)

    def lit(addr, count):
        assert db <= addr <= db + len(rodata) - count
        return rodata[addr-db:addr-db+count]

    def template(addr):
        parts = []
        while len(parts) < 24:
            k = lit(addr, 1)[0]
            addr += 1
            if not k:
                return "".join(parts)
            if k == 192:
                parts.append("{}")
            else:
                assert k < 128
                parts.append(lit(addr, k).decode())
                addr += k
        raise AssertionError("unterminated template")

    seq(0x3bebe76, "cmp rdx, 2|jne 0x3bebed0")
    seq(0x3bebeb1, "lea rcx, [rax + 0x48]|mov qword ptr [rsp + 0x18], rcx|lea rcx, [rax + 8]|test rax, rax|jne 0x3bebee6")
    seq(fold + fields[0]["offset"] - 1, "call 0x37c5ba0|mov rcx, rdx|test rax, rax|je 0x3bec0a2|mov rdi, qword ptr [rax]")
    seq(0x3bebf1c, "imul rsi, qword ptr [rcx + 0x10]")
    seq(0x3bebf27, "mov edi, dword ptr [rcx]")
    seq(0x37c5d71, "lea rax, [rcx + rdx*8]|add rax, 0x2c8|shl rdx, 6|add rdx, rcx")
    seq(0x37c5be3, "xor eax, eax|pop rcx|ret ")
    seq(0x446eff2, "lea rbp, [rsp + 0x7a0]")
    seq(0x446f67f, "cmp rdi, 2|je 0x446f6be")
    seq(0x446f690, "mov rdi, rbp|call 0x37c5ba0|test rax, rax|jne 0x446f728|jmp 0x446f900")
    seq(0x446f6b0, "mov rdi, qword ptr [rsp + 0x7a0]|cmp rdi, 2|jne 0x446f690")
    assert seq(0x446f6be,
        "mov rax, qword ptr [rsp + 0x7a8]|mov rcx, qword ptr [rsp + 0x7b0]|cmp rax, rcx|jne 0x446f70f|"
        "lea rdx, [rsp + 0xa08]|movups xmm0, xmmword ptr [rdx - 0x250]|movups xmmword ptr [rdx - 0x260], xmm0|"
        "mov qword ptr [rsp + 0x7b8], rax|mov qword ptr [rsp + 0x7c0], rcx|"
        "mov rax, qword ptr [rsp + 0x7a8]|cmp rax, qword ptr [rsp + 0x7b0]|je 0x446f8e5|"
        "lea rcx, [rax + 0x48]|mov qword ptr [rsp + 0x7a8], rcx|lea rdx, [rax + 8]|test rax, rax|je 0x446f900") == 0x446f728
    seq(0x446f8e5, "xor eax, eax|lea rdx, [rax + 8]|test rax, rax|jne 0x446f728")
    seq(0x446f728,
        "mov rax, qword ptr [rax]|mov qword ptr [rsp + 0xa80], rax|mov qword ptr [rsp + 0xa88], rdx|"
        "cmp qword ptr [rdx + 0x10], 0|je 0x446f6b0|cmp dword ptr [rdx], 0|jne 0x446f6b0")
    # Follow address-of chains through the straight-line construction of fmt arguments.
    stack = {}
    pc = 0x446f74f
    while pc < 0x446f878:
        n, op, args = i[pc]
        dest, src = args.split(", ")
        if op == "lea":
            value = rip(pc, dest) if "rip" in src else src
            if dest == "rax":
                acc = value
            else:
                stack[dest] = value
        else:
            assert op == "mov" and src == "rax"
            stack[dest.removeprefix("qword ptr ")] = acc
        pc += n
    assert stack["rdx"] == "[rsp + 0x430]" and stack["rdi"] == "[rsp + 0x6c0]"
    inner = template(stack[stack["[rsp + 0x430]"]])
    outer = template(stack["rsi"])
    assert inner == "{} non-zero final szi"
    assert outer == "{} @@ [user: {}] @ [position_index: {}] @ [asset: {}] @ [position: {}]"
    assert stack[stack["[rsp + 0x460]"]] == "[rsp + 0xa80]"
    assert stack[stack["[rsp + 0x470]"]] == "[rsp + 0xa88]"
    assert stack["[rsp + 0x468]"] == 0x41caa80
    wrapper = stack["[rsp + 0x478]"]
    assert wrapper == 0x41cac00
    seq(wrapper + 0x12, "mov qword ptr [rsp + 0x18], rdi")
    debug = rip(wrapper + 0x17, "rax")
    assert debug == 0x44dbc30
    seq(wrapper + 0x1e, "mov qword ptr [rsp + 0x20], rax")
    seq(wrapper + 0x36, "lea rcx, [rsp + 0x18]|call qword ptr [rip + 0x2314aaf]")
    seq(debug + 14, "mov rcx, qword ptr [rdi]|mov r10, qword ptr [rcx]|lea r9, [r10 + 0x10]")
    seq(0x44dbc8e, "mov edx, 8|mov r8d, 3")
    assert lit(rip(0x44dbc80, "rsi"), 8) == b"Position"
    assert lit(rip(0x44dbc87, "rcx"), 3) == b"szi"
    seq(0x446f878, "call qword ptr [rip + 0x206fe6a]|mov rbx, qword ptr [rsp + 0x130]|cmp rbx, qword ptr [rsp + 0x120]|jne 0x446f89e")
    seq(0x446f89e,
        "mov rax, qword ptr [rsp + 0x128]|lea rcx, [rbx + rbx*2]|mov rdx, qword ptr [rsp + 0x6d0]|"
        "mov qword ptr [rax + rcx*8 + 0x10], rdx|movups xmm0, xmmword ptr [rsp + 0x6c0]|"
        "movups xmmword ptr [rax + rcx*8], xmm0|inc rbx|mov qword ptr [rsp + 0x130], rbx|"
        "mov rdi, qword ptr [rsp + 0x7a0]|cmp rdi, 2|jne 0x446f690|jmp 0x446f6be")
    return outer.replace("{}", inner, 1)

print(verify(ins, data))
print("3bebed5 + 446f693 -> 37c5ba0 | flat +72 value +8 | asset a80 position a88")
print("41cac00 -> 44dbc30 Position.szi +16 != 0 and dword +0 == 0 -> append 24")

# Reverse normal CFG, treating calls as preserving SysV rbp.
pred = defaultdict(set)
defs = set()
md.detail = True
for inst in md.disasm(bodies[owner], owner):
    pc = inst.address
    op, args = inst.mnemonic, inst.op_str
    if op.startswith("j") and args.startswith("0x"):
        pred[int(args, 16)].add(pc)
    if op not in ("jmp", "ret", "ud2"):
        pred[pc + inst.size].add(pc)
    writes = {inst.reg_name(reg) for reg in inst.regs_access()[1]}
    if writes.intersection({"rbp", "ebp", "bp", "bpl"}):
        defs.add(pc)
succ = defaultdict(set)
for dest, origins in pred.items():
    for origin in origins:
        succ[origin].add(dest)
reachable, pending = set(), [owner]
while pending:
    pc = pending.pop()
    if pc in reachable:
        continue
    reachable.add(pc)
    pending.extend(succ[pc])
assert 0x446f690 in reachable
seen, todo = set(), [0x446f690]
while todo:
    pc = todo.pop()
    if pc in seen:
        continue
    seen.add(pc)
    if pc not in defs:
        assert pred[pc], hex(pc)
        todo.extend(pred[pc] & reachable)
assert defs & seen
for pc in defs & seen:
    assert ins[pc][1:] == ("lea", "rbp, [rsp + 0x7a0]")
print("rbp rsp+7a0 definitions", len(defs & seen), *(f"{x:x}" for x in sorted(defs & seen)))

# Isolate semantic checks after authentication, corrupt only private rodata copies.
for name, address, original, replacement in [
    ("asset label", 0x430b95, b"asset", b"other"),
    ("debug field", 0x7d13be, b"szi", b"ntl"),
    ("inner length", 0x430b55, b"\x13", b"\xff"),
]:
    off = address - db
    assert data[off:off+len(original)] == original
    bad = bytearray(data)
    bad[off:off+len(original)] = replacement
    try:
        verify(ins, bad)
    except AssertionError:
        print("REJECT", name, hex(address))
    else:
        raise AssertionError(name)

bad_edges = ins.copy()
size, branch, destination = ins[0x446f749]
assert branch == "jne"
bad_edges[0x446f749] = (size, "je", destination)
try:
    verify(bad_edges, data)
except AssertionError as error:
    assert error.args[0][0] == "0x446f749"
    print("REJECT reversed decoded mode edge 446f749")
else:
    raise AssertionError("mode branch")
