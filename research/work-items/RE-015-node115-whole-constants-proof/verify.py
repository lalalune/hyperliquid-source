"""Run from repo root. Only the freshly compiled Rust probe is executed."""
from pathlib import Path
from hashlib import sha256
from struct import iter_unpack, pack, unpack
import json
import subprocess
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

def _strict_object_pairs_270_0238(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



def check(cond, msg):
    if not cond:
        raise ValueError(msg)


def digest(data):
    return sha256(data).hexdigest()


target = Path("artifacts/node/115/hl-node")
data = target.read_bytes()
check(digest(data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "digest")
print("node115", digest(data), "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(target.open("rb"))
sections = [elf.get_section_by_name(s) for s in (".text", ".rodata", ".data.rel.ro")]


def read(addr, size):
    for s in sections:
        off = addr - s["sh_addr"]
        if 0 <= off <= s["sh_size"] - size:
            start = s["sh_offset"] + off
            return data[start:start + size]
    raise ValueError(hex(addr))


frames = eh_frame_records(data)[1]
ends = {f["start"]: f["end"] for f in frames}
windows = json.loads(Path("research/catalogue/byte-coverage.json").read_text(), object_pairs_hook=_strict_object_pairs_270_0238)["windows"]
registered = {w["start"]: w for w in windows if w["target"] == "node115"}


def body(a):
    b = read(a, ends[a] - a)
    if a in registered:
        w = registered[a]
        check(ends[a] == w["end"] and digest(b) == w["target_body_sha256"], hex(a))
    return b


# Independent CGU partition from the mapped bounds and live unwind records.
cgu = sorted(f["start"] for f in frames if 0x1772f80 <= f["start"] < 0x1778ad7)
check(len(cgu) == 40 and ends[cgu[-1]] == 0x1778ad7, "CGU")
for a, b in zip(cgu, cgu[1:]):
    gap = b - ends[a]
    check(gap >= 0 and read(ends[a], gap) == b"\xcc" * gap, "padding")
owned = {a for a, w in registered.items() if w["component"] == "constants"}
check(set(cgu) - owned == {0x1775ee0, 0x1776c20}, "CGU exceptions")
for group, addresses in [("CGU", cgu), ("outside-CGU constants", sorted(owned - set(cgu)))]:
    print(group, len(addresses), sum(len(body(a)) for a in addresses), "bytes",
          "raw", sum(registered[a]["raw_equal"] for a in addresses))
print("CGU exceptions", [(hex(a), registered[a]["component"]) for a in sorted(set(cgu) - owned)])

slots = {0x64e0918: 0x64f06c0, 0x64f06c0: 0x17785f0, 0x64e2418: 0x17783e0,
         0x6411238: 0x1774c80, 0x64df9f0: 0x5c87d50, 0x64e2408: 0x1774e60,
         0x64df720: 0x167fa70, 0x64df6e8: 0x141e3a0, 0x64e1050: 0x154abf0}
rels = [(a, t, v) for a, t, v in iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
        if a in slots or (t == 8 and v == 0x167fa70)]
check(sorted(rels) == sorted((a, 8, v) for a, v in slots.items()), "relative bindings / unique pad")
for a, _, v in rels:
    print("RELATIVE", hex(a), hex(v))
for a in sorted(set(slots.values()) - {0x64f06c0} | {0x5a6dd30, 0x59dbfb0, 0x5616320, 0x5614960}):
    w = registered.get(a, {})
    print("FDE", hex(a), len(body(a)), w.get("component", "-"), w.get("raw_equal_bytes", "-"))

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(a, b):
    ins = list(md.disasm(b, a))
    check(sum(i.size for i in ins) == len(b), "incomplete decode")
    return ins


def rip(i):
    mem, = [op.mem for op in i.operands if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP]
    return i.address + i.size + mem.disp


def op(i):
    if "[rip" in i.op_str:
        return i.mnemonic + " " + i.op_str.split("[rip")[0] + hex(rip(i))
    return i.mnemonic + " " + i.op_str


def sequence(ins, expected):
    actual = [op(i) for i in ins]
    check(actual == expected.split("|"), str(actual))


caller = 0x5a6dd30
code = {i.address: i for i in decode(caller, body(caller))}


def walk(start, stop):
    result = []
    while start < stop:
        i = code[start]
        result.append(i)
        start += i.size
    check(start == stop, "boundary")
    return result


# Select the normal path from entry, skipping taken error/bypass edges.
prefix = walk(caller, 0x5a6ded4)
check([op(i) for i in prefix if i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_RET)] ==
      ["jne 0x5a6e085", "je 0x5a6e02b", "je 0x5a6e01d", "je 0x5a6ded4"], "entry")
sequence(walk(0x5a6de21, 0x5a6de75),
         "cmp bpl, 2|je 0x5a6e02b|mov qword ptr [rsp + 0xd8], r14|mov qword ptr [rsp + 0xe0], r13|"
         "lea rdi, [rsp + 0x50]|call qword ptr 0x64e1050|movabs rax, 0x8000000000000000|"
         "cmp qword ptr [rsp + 0x50], rax|je 0x5a6e01d|mov rax, qword ptr [rsp + 0x60]|"
         "mov qword ptr [rsp + 0xb0], rax|movups xmm0, xmmword ptr [rsp + 0x50]|"
         "movaps xmmword ptr [rsp + 0xa0], xmm0")
sequence(walk(0x5a6ded4, 0x5a6dee6),
         "mov rbx, qword ptr 0x64e0918|mov eax, dword ptr [rbx + 0x50]|test eax, eax|jne 0x5a6e0ef")
sequence(walk(0x5a6e0ef, 0x5a6e125),
         "mov qword ptr [rsp + 0x10], rbx|lea rax, [rsp + 0x10]|mov qword ptr [rsp + 0x50], rax|"
         "lea rdi, [rbx + 0x50]|lea rcx, 0x6411220|lea r8, 0x6411248|lea rdx, [rsp + 0x50]|"
         "mov esi, 1|call qword ptr 0x64df9f0|jmp 0x5a6dee6")
sequence(walk(0x5a6dee6, 0x5a6df53),
         "movzx eax, byte ptr [rbx + 0x48]|mov byte ptr [rsp + 0xe], al|"
         "lea rax, [rsp + 0xa0]|mov qword ptr [rsp + 0x50], rax|lea rax, 0x59dbfb0|"
         "mov qword ptr [rsp + 0x58], rax|lea rax, [rsp + 0xe]|mov qword ptr [rsp + 0x60], rax|"
         "mov rax, qword ptr 0x64e2408|mov qword ptr [rsp + 0x68], rax|lea rax, [rsp + 0xd8]|"
         "mov qword ptr [rsp + 0x70], rax|lea rax, 0x5616320|mov qword ptr [rsp + 0x78], rax|"
         "lea rsi, 0x433d58|lea rdi, [rsp + 0xc0]|lea rbx, [rsp + 0x50]|mov rdx, rbx|"
         "call qword ptr 0x64df6e8")
sequence(walk(0x5a6df53, 0x5a6dfac),
         "lea rax, 0x93afa1|mov qword ptr [rsp + 0x68], rax|mov qword ptr [rsp + 0x70], 0x18|"
         "movups xmm0, xmmword ptr [rsp + 0xc0]|movaps xmmword ptr [rsp + 0x50], xmm0|"
         "mov rax, qword ptr [rsp + 0xd0]|mov qword ptr [rsp + 0x60], rax|"
         "movabs rax, 0x8000000000000000|mov qword ptr [rsp + 0x30], rax|mov qword ptr [rsp], rbx|"
         "lea rdi, [rsp + 0x10]|lea rsi, [rsp + 0x30]|xor edx, edx|xor r8d, r8d|xor r9d, r9d|call 0x5614960")
for a in (0x17785f0, 0x1774c80):
    code.update({i.address: i for i in decode(a, body(a))})
for a, expected in [(0x1778600, "mov r14, rdi"), (0x1778698, "call qword ptr 0x64e2418"),
                    (0x17786ce, "mov byte ptr [r14 + 0x48], al"), (0x1774ca0, "call qword ptr [rbx]"),
                    (0x1774ca2, "movups xmm0, xmmword ptr [rsp + 0x40]"),
                    (0x1774ca7, "movups xmmword ptr [rbx + 0x40], xmm0")]:
    sequence([code[a]], expected)
    print(hex(a), op(code[a]))
print("consumer", digest(body(caller)), "fast/slow -> 0x5a6dee6 -> format -> 0x5614960")

# Resolve symbol references from the Rust object's own format invocation.
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
subprocess.run(["bash", str(Path(__file__).with_name("build.sh"))], check=True)
obj = ELFFile(open("work/whole115-ck.o", "rb"))


def refs(section):
    r = obj.get_section_by_name(".rela" + section.name)
    syms = obj.get_section(r["sh_link"])
    return [(rel, syms.get_symbol(rel["r_info_sym"])) for rel in r.iter_relocations()]


fn, = [s for s in obj.iter_sections() if s.name.startswith(".text.") and "checkpoint10checkpoint" in s.name]
links = sorted(refs(fn), key=lambda x: x[0]["r_offset"])
check([r["r_info_type"] for r, _ in links] == [2, 9, 2, 2, 9], "reference types")
check("aws_name..AwsName" in links[1][1].name and "format_inner" in links[4][1].name, "callee")
pad, = [slot for slot, _, value in rels if value == 0x167fa70]
for idx, va, name in [(0, 0x59dbfb0, "Root"), (2, 0x5616320, "Stamp")]:
    section = obj.get_section(links[idx][1]["st_shndx"])
    check(name in section.name, name)
    (rel, sym), = refs(section)
    check("9Formatter3pad" in sym.name and rel["r_info_type"] == 9, "pad GOTPCREL")
    raw = section.data()
    off = rel["r_offset"]
    placed = raw[:off] + pack("<i", pad + rel["r_addend"] - (va + off)) + raw[off + 4:]
    check(placed == body(va), name + " placement")
    print(name, hex(va), "offset", off, "A", rel["r_addend"], "raw", raw.hex(), "placed", placed.hex())

sym = links[3][1]
start = sym["st_value"]
template = obj.get_section(sym["st_shndx"]).data()[start:start + sym["st_size"]]
check(template == read(0x433d58, 42), "format template")
print("template", template.hex())
fmt = 0x1774e60
arms = decode(fmt, body(fmt))
sequence(arms[:6], "mov rax, rsi|movzx ecx, byte ptr [rdi]|lea rdx, 0x481bd0|"
         "movsxd rcx, dword ptr [rdx + rcx*4]|add rcx, rdx|jmp rcx")
table = rip(arms[2])
entries = {i.address: n for n, i in enumerate(arms)}
offsets = read(table, 79 * 4)


def names(blob):
    result = []
    for delta, in iter_unpack("<i", blob):
        n = entries[table + delta]
        block = arms[n:n+4]
        ptr = rip(block[0])
        size = block[1].operands[1].imm
        length = str(size) if size < 10 else hex(size)
        sequence(block, f"lea rsi, {ptr:#x}|mov edx, {length}|"
                 "mov rdi, rax|jmp qword ptr 0x64df720")
        check(block[1].operands[1].type == cs.CS_OP_IMM, "length")
        result.append(read(ptr, size))
    return result


actual = subprocess.check_output(["work/whole115-ck"])


def compare(blob):
    expected = bytearray()
    for tag, name in enumerate(names(blob)):
        for root, stamp in [("", ""), ("/test/α", "20261217"), ("a/", "x.y")]:
            args = iter([root.encode(), name, stamp.encode()])
            pos = 0
            expected.extend(f"{tag}\t".encode())
            while template[pos]:
                token = template[pos]
                pos += 1
                if token == 0xc0:
                    expected.extend(next(args))
                else:
                    check(token < 128, "literal")
                    expected.extend(template[pos:pos + token])
                    pos += token
            check(pos == len(template) - 1 and next(args, None) is None, "format consumption")
            expected.extend(b"\n")
    check(expected == actual, "path mismatch")


check(len(set(names(offsets))) == 79 and len(actual.splitlines()) == 237, "case count")
compare(offsets)
print("paths", len(actual.splitlines()), digest(actual), "unique names", len(set(names(offsets))))
# Swap two valid case destinations. No digest check or malformed instruction can reject it.
try:
    compare(offsets[4:8] + offsets[:4] + offsets[8:])
except ValueError as error:
    check(str(error) == "path mismatch", str(error))
    print("swapped cases 0/1 rejected:", error)
else:
    raise ValueError("accepted switched cases")
