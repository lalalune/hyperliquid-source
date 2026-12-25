"""Static Linux x86-64 #115 ReferenceOracle.utl proof. MIT."""
import csv
import hashlib
import json
import struct
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
target = Path("artifacts/node/115/hl-node")
crate = Path("src/node115-risk-user-states-pretty")
prior = Path("research/work-items/RE-007-i3916-clearinghouse-pretty")
sha = lambda data: hashlib.sha256(data).hexdigest()
binary = target.read_bytes()
assert sha(binary) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha(binary), "capstone", cs.__version__)
for path, digest in [
    ("app/Cargo.toml", "1de48bc0e937d0cad0dd430785817f14754ab517182c8dabfc0b339644f9f965"),
    ("app/src/main.rs", "64db5298f68eb33bc581e1b048226e90349adcbbf5f2ecf02010cccba78c9541"),
    ("book/src/lib.rs", "11decdfc2a11fd089590e75274952465d8d7ad546f648ae6afa447aa08523e38"),
]:
    assert sha((crate / path).read_bytes()) == digest
assert "book::write_refo(unsafe { &*ro })" in (crate / "app/src/main.rs").read_text()
assert "pub utl: seqmap::L1Map<String, UtlRow>" in (crate / "book/src/lib.rs").read_text()
with target.open("rb") as stream:
    elf = ELFFile(stream)
    sections = [elf.get_section_by_name(n).header for n in (".text", ".rodata", ".eh_frame")]
    rela = elf.get_section_by_name(".rela.dyn").data()

def read(va, size):
    for h in sections:
        delta = va - h.sh_addr
        if 0 <= delta <= h.sh_size - size:
            pos = h.sh_offset + delta
            return binary[pos:pos + size]
    raise ValueError(hex(va))

root, peer, entry, seq = 0x3670400, 0x3bee490, 0x4665020, 0x4629a60
tree, raw, collect, display = 0x37c6000, 0x3ee7590, 0x4592eb0, 0x46dd720
wanted = {root, peer, entry, seq, tree, raw, collect, display, 0x4713ba0,
          0x43bd910, 0x2eabb50, 0x1680500, 0x1628bc0, 0x162a760}
catalogue = Path("research/catalogue/byte-coverage.json")
windows = {r["start"]: r for r in json.loads(catalogue.read_bytes())["windows"]
           if r["start"] in wanted}
bodies = {}
with open("work/index/node-115-fde.tsv") as f:
    for row in csv.DictReader(f, delimiter="\t"):
        a = int(row["start_va"], 16)
        if a not in wanted:
            continue
        p = int(row["fde_va"], 16)
        back, rel, size = struct.unpack("<IiI", read(p + 4, 12))
        assert p + 4 - back == int(row["cie_va"], 16)
        assert p + 8 + rel == a and a + size == int(row["end_va"], 16) == windows[a]["end"]
        bodies[a] = read(a, size)
        assert sha(bodies[a]) == windows[a]["target_body_sha256"]
assert bodies.keys() == wanted
print("FDE + catalogue hashes", len(bodies), "risk", windows[root]["id"])
records = (prior / "records.json").read_bytes()
assert sha(records) == "9fe6e84abd4c4eccb1282deeae1f8a55cec5561fc2574f3455e430a27aabab2e"
r = next(x for x in json.loads(records)["records"] if x["start"] == root)
off = r["source_offset"]
src = (prior / "bodies.bin").read_bytes()[off:off + r["built_bytes"]]
assert sha(src) == r["source_body_sha256"] and sha(bodies[root]) == r["target_body_sha256"]
assert len(src) == len(bodies[root]) == 600
mask = {i for x in r["relocations"] for i in range(x["offset"], x["offset"] + x["width"])}
diff = [i for i, (s, t) in enumerate(zip(src, bodies[root])) if s != t]
assert set(diff) <= mask and len(diff) == 72
assert len(mask) == windows[root]["relocation_bytes"]
print("recon write_refo source", sha(src), "target", sha(bodies[root]))
print("raw unequal offsets decimal", *diff)
print("unmasked equal", len(src) - len(mask), "masked", len(mask))
assert [(x["offset"], x["kind"], x["width"], x["addend"]) for x in r["relocations"]
        if x["offset"] in (143, 158)] == [(143, 2, 4, -4), (158, 4, 4, -4)]
for x in r["relocations"]:
    if x["offset"] in (143, 158):
        print("utl source relocation offset/type/width/addend", *(x[k] for k in ("offset", "kind", "width", "addend")))

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True

def decode(start, data):
    ins = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in ins.values()) == len(data)
    return ins

def reachable(ins, start, stop):
    todo, seen = [start], set()
    while todo:
        a = todo.pop()
        if a == stop:
            return True
        if a in seen or a not in ins:
            continue
        seen.add(a)
        i = ins[a]
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret", "ud2"):
            todo.append(a + i.size)
    return False

def rip(i):
    assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + i.disp

def prove(data, relocations):
    code = {a: decode(a, data[a]) for a in (root, peer, entry, seq, tree, raw, collect, display)}
    got = {k: v for k, t, v in struct.iter_unpack("<QQq", relocations) if t == 8}

    def path(a, *sites):
        for u, v in zip((a,) + sites, sites):
            assert reachable(code[a], u, v), hex(v)

    def block(a, pc, *expected):
        for text in expected:
            i = code[a][pc]
            assert i.mnemonic + " " + i.op_str == text, hex(pc)
            pc += i.size

    for a, save, site, offset, key in [(root, 0x367041b, 0x3670488, 32, b"utl"),
                                       (peer, 0x3bee4a7, 0x3bee53b, 64, b"ldb")]:
        path(a, save, site, site + 21)
        block(a, save, "mov rbx, rdi")
        block(a, site, f"lea rcx, [rbx + {offset:#x}]")
        assert read(rip(code[a][site + 4]), 3) == key
        block(a, site + 11, "lea rdi, [rsp + 8]", "mov edx, 3", "call 0x4665020")
    path(entry, 0x466502f, 0x466506a, 0x4665075, 0x46650ed, 0x4665126)
    path(entry, 0x4665097, 0x46650d2, 0x46650ed, 0x4665126, 0x4665130)
    block(entry, 0x4665029, "mov r14, rcx", "mov rbx, rdi", "call 0x4713ba0")
    block(entry, 0x466506a, "mov rax, qword ptr [r14]", "mov rcx, rax", "neg rcx", "jno 0x4665097")
    block(entry, 0x46650d2, "shl rdx, 5", "add rdx, rsi", "shl rax, 5", "add rax, rsi",
          "shl rcx, 5", "add rcx, rsi", "mov r8d, 2")
    block(entry, 0x466511e, "lea rsi, [rsp + 8]", "mov rdi, rbx", "call 0x4629a60",
          "test rax, rax", "jne 0x4665134", "mov byte ptr [rbx + 0x20], 1")
    path(entry, 0x466516a, 0x4665058)
    block(entry, 0x466516a, "call 0x43bd910")
    path(seq, 0x4629b45, 0x4629b85, 0x4629bb3, 0x4629bc0, 0x4629d84, 0x4629e51)
    path(seq, 0x4629ba5, 0x4629bb3)
    block(seq, 0x4629b45, "cmp qword ptr [rsp + 0x10], 2", "jne 0x4629ba0")
    block(seq, 0x4629b85, "lea rcx, [rax + 0x20]", "mov qword ptr [rsp + 0x18], rcx",
          "lea rdx, [rax + 0x14]", "test rax, rax", "jne 0x4629bb3")
    block(seq, 0x4629ba5, "call 0x37c6000", "test rax, rax", "je 0x462a036",
          "mov qword ptr [rsp + 0x60], rax")
    path(tree, 0x37c61c1)
    block(tree, 0x37c61c1, "lea rax, [rcx + rcx*4]", "lea rax, [rdx + rax*4]",
          "add rax, 8", "lea rcx, [rcx + rcx*2]", "lea rdx, [rdx + rcx*4 + 0xe4]")
    block(seq, 0x4629bc0, "mov qword ptr [rsp + 0x58], rdx")
    block(seq, 0x4629d68, "mov esi, 0x2a", "mov ecx, 0x14", "lea rdi, [rsp + 0x70]",
          "mov rdx, qword ptr [rsp + 0x60]", "mov r12, qword ptr [rsp + 8]", "mov r8, r12", "call 0x3ee7590")
    block(seq, 0x4629e30, "mov rax, qword ptr [rsp + 0x58]", "mov qword ptr [rsp + 0x68], rax",
          "lea rax, [rsp + 0x68]", "mov qword ptr [rsp + 0x70], rax", "mov r12, qword ptr [rsp + 8]",
          "mov rdi, r12", "lea rsi, [rsp + 0x70]", "call 0x4592eb0")
    block(raw, 0x3ee759d, "xor r8d, r8d")
    path(collect, 0x4592ed9, 0x4592f05, 0x4592f27)
    assert rip(code[collect][0x4592f05]) == display
    path(display, 0x46dd733, 0x46dd744, 0x46dd75a, 0x46dd76b)
    block(display, 0x46dd744, "mov esi, 0x54", "call qword ptr [rax + 0x20]")
    block(display, 0x46dd75a, "add r14, 4")
    for a, pc, dest in [(raw, 0x3ee75a0, 0x2eabb50), (collect, 0x4592f27, 0x1680500),
                        (display, 0x46dd733, 0x1628bc0), (display, 0x46dd76b, 0x162a760)]:
        path(a, pc)
        assert got[rip(code[a][pc])] == dest, hex(pc)

# Enumerate candidate E8 displacements, then check instruction boundaries and paths in prove.
text = sections[0]
pos = text.sh_offset
limit = pos + text.sh_size
refs = []
while (pos := binary.find(b"\xe8", pos, limit - 4)) != -1:
    va = pos - text.sh_offset + text.sh_addr
    if va + 5 + struct.unpack_from("<i", binary, pos + 1)[0] == entry:
        refs.append(va)
    pos += 1
assert refs == [0x367049d, 0x3bee550]
prove(bodies, rela)
print("367049d utl +20 / 3bee550 ldb +40 -> 4665020 -> 4629a60 (hex)")
print("deque stride 32 split 20 | tree 0x37c6000 +8+20*i / +228+12*i")
print("key 4629d84 -> 3ee7590 -> 2eabb50 (20 bytes, scratch 42, skip=0)")
print("value 4629e51 -> 4592eb0 -> 1680500 fmt 46dd720 -> 1628bc0 T 162a760")
for a, pos, reason in [(entry, 0x4665127, "0x4665126"), (seq, 0x4629b91, "0x4629b8e"),
                       (None, rela.index(struct.pack("<QQq", 0x64e1160, 8, 0x162a760)) + 16, "0x46dd76b")]:
    changed = bytearray(rela if a is None else bodies[a])
    changed[pos - (a or 0)] ^= 1
    try:
        prove(bodies if a is None else {**bodies, a: bytes(changed)}, changed if a is None else rela)
    except AssertionError as exc:
        assert str(exc) == reason, exc
        print("rejected", reason)
    else:
        raise AssertionError("accepted corruption")
