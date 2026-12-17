"""Static #115 sequence-reader xrefs. Run from checkout root."""
import bisect
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import tarfile

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

root = Path("research/work-items")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda x: hashlib.sha256(x).hexdigest()
target = Path("artifacts/node/115/hl-node")
b = target.read_bytes()
assert sha(b) == digest
print("RE-002 #115", digest, "capstone", cs.__version__)
name = "jsonrpsee-types"
inv = json.loads((root / "RE-002-node115-vendor-inventory/inventory.json").read_text())
assert inv["target"]["sha256"] == digest
[row] = [r for r in inv["vendored"] if r["directory"] == name]
assert row["version_in_path"] is None and row["source_files"] == ["src/params.rs"]
facts = json.loads((root / "RE-002-build-provenance/provenance-115.json").read_text())
[fact] = [r for r in facts["facts"] if r["value"] == {"dir": name, "version_in_path": None}]
path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/jsonrpsee-types/src/params.rs"
loc = b.index(path)
assert b.count(name.encode()) == 1
assert fact["evidence"] == dict(file_offset=hex(loc + path.index(b"z_vendor")),
                                section=".rodata", occurrences=1)
with target.open("rb") as f:
    elf = ELFFile(f)
    text, ro, data, rel, eh = [elf.get_section_by_name(n) for n in
        (".text", ".rodata", ".data.rel.ro", ".rela.dyn", ".eh_frame")]
    reloc = {a: v for a, k, v in struct.iter_unpack("<QQq", rel.data()) if k == 8}


def offset(section, va, size):
    delta = va - section["sh_addr"]
    assert 0 <= delta <= section["sh_size"] - size
    return section["sh_offset"] + delta


assert offset(ro, loc, len(path)) == loc
slots = {}
for addr, value in reloc.items():
    if value == loc:
        length, line, col = struct.unpack_from("<QII", b, offset(data, addr, 24) + 8)
        assert length == len(path) and (line, col) in [(183, 31), (194, 18)]
        slots[addr] = line
        print("RELATIVE", hex(addr), "->", hex(value), length, line, col)
assert len(slots) == 4
assert reloc[0x64df670] == 0x16806c0 and reloc[0x64df6e8] == 0x141e3a0
prefix = b"Invalid params. Expected one of '[', ']' or ',' but found "
fmt = bytes([len(prefix)]) + prefix + b"\xc0\0"
assert b[offset(ro, 0x441181, len(fmt)):][:len(fmt)] == fmt

# Optional comparison of checksum-pinned published archives, never extracted.
if sys.argv[1:] == ["--sources"]:
    fragments = set()
    for version, pin in [
        ("0.24.7", "a178c60086f24cc35bb82f57c651d0d25d99c4742b4d335de04e97fa1f08a8a1"),
        ("0.26.0", "bc88ff4688e43cc3fa9883a8a95c6fa27aa2e76c96e610b737b6554d650d7fd5"),
        ("0.26.1", "e6e6de48c2fb8ba2773f4429c28349576f98d73a3b1d647d963f96df53210312"),
    ]:
        archive = Path(f"work/j{version}.crate")
        assert sha(archive.read_bytes()) == pin
        with tarfile.open(archive) as tf:
            src = tf.extractfile(f"{name}-{version}/src/params.rs").read()
        lines = src.splitlines(keepends=True)
        chunk = b"".join(lines[172:203])
        assert prefix in chunk and b"trim_start()" in chunk
        fragments.add(chunk)
        print(version, "params.rs", sha(src), "173-203", sha(chunk))
    assert len(fragments) == 1

fde = {}
for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
    start, end, _, section, record, cie, *_ = line.split("\t")
    if section == ".text":
        fde[int(start, 16)] = tuple(int(v, 16) for v in (end, record, cie))
starts = sorted(fde)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(a):
    e, record, cie = fde[a]
    # zPLR with pcrel sdata4 FDE pointer encoding.
    c = offset(eh, cie, 25)
    assert b[c+8:c+14] == b"\x01zPLR\0" and b[c+24] == 0x1b
    n, back, delta, size = struct.unpack_from("<IIiI", b, offset(eh, record, 16))
    assert n >= 12 and record + 4 - back == cie
    assert record + 8 + delta == a and size == e-a
    pos = offset(text, a, size)
    ins = list(md.disasm(b[pos:pos+size], a))
    assert ins[-1].address + ins[-1].size == e
    by_pc = {i.address: i for i in ins}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            dest = i.operands[0].imm
            if a <= dest < e:
                assert dest in by_pc
    return by_pc


def rip(i):
    for op in i.operands:
        if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
            return i.address + i.size + op.mem.disp


def call(i):
    if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM:
        return i.operands[0].imm


def scan():
    code = memoryview(b)[text["sh_offset"]:text["sh_offset"]+text["sh_size"]]
    refs, edges = {}, {}
    for m in re.finditer(rb"(?=([\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]....))", code, re.S):
        pc = text["sh_addr"] + m.start()
        dest = pc + 7 + struct.unpack_from("<i", m[1], 3)[0]
        if dest in slots:
            a = starts[bisect.bisect_right(starts, pc)-1]
            refs.setdefault(a, {})[pc] = dest
    readers = {a for a in refs if 0x2d0f2e0 <= a <= 0x2d10a60}
    for m in re.finditer(b"\xe8", code):
        pc = text["sh_addr"] + m.start()
        dest = pc + 5 + struct.unpack_from("<i", code, m.start()+1)[0]
        if dest in readers:
            a = starts[bisect.bisect_right(starts, pc)-1]
            edges.setdefault(a, {})[pc] = dest
    return refs, edges


refs, edges = scan()
assert len(refs) == 14 and sum(map(len, refs.values())) == 30
for a, sites in refs.items():
    body = decode(a)
    seq = list(body.values())
    k = 2 if a == 0x2d0bee0 else 1
    assert sorted(slots[t] for t in sites.values()) == [183]*k + [194]*k
    for pc, t in sites.items():
        i = body[pc]
        assert i.mnemonic == "lea" and rip(i) == t and i.op_str.startswith("r8,")
        j = seq.index(i)
        first = next(x for x in seq[j+1:j+10] if x.mnemonic == "call")
        assert rip(first) == 0x64df670
    formats = [i.address for i in seq if rip(i) == 0x441181]
    assert len(formats) == k
    print(hex(a), "location", *(f"{pc:x}->{t:x}" for pc,t in sites.items()),
          "format", *(hex(x) for x in formats))
print("direct calls")
for a, sites in edges.items():
    body = decode(a)
    assert all(call(body[pc]) == t for pc, t in sites.items())
    print(hex(a), *(f"{pc:x}->{t:x}" for pc,t in sites.items()))
print("callers", len(edges), "edges", sum(map(len, edges.values())))
assert len(edges) == 18 and sum(map(len, edges.values())) == 30
decoders = {
    0x2d0f2e0: 0x1d6c2c0, 0x2d0f5a0: 0x1d6c700,
    0x2d0f8f0: 0x1d6b370, 0x2d0fc60: 0x1d6b6b0,
    0x2d0fff0: 0x1d6b530, 0x2d10310: 0x1d6c480,
    0x2d10750: 0x1d6c160, 0x2d10a60: 0x1d6b1f0,
}
assert {d for sites in edges.values() for d in sites.values()} == set(decoders)
for a, decoder in decoders.items():
    seq = list(decode(a).values())
    comparisons = [j for j,i in enumerate(seq) if i.mnemonic == "cmp"][:3]
    assert [seq[j].op_str for j in comparisons] == ["eax, 0x2c", "eax, 0x5b", "eax, 0x5d"]
    comma, bracket, close = [seq[j+1] for j in comparisons]
    assert close.mnemonic == "jne"
    assert comma.mnemonic == bracket.mnemonic == "je"
    assert comma.operands[0].imm == bracket.operands[0].imm
    assert [call(i) for i in seq if call(i)][:4] == [decoder, 0x2d10f30, 0x2d10d80, 0x25fa840]
    assert any(i.mnemonic == "call" and rip(i) == 0x64df6e8 for i in seq)
    print(hex(a), "skip", hex(comma.operands[0].imm), "close-test", close.op_str,
          "decoder", hex(decoder))

# Distinguish two reader ABIs even when both are passed the same cursor.
def check_chain(seq, expected):
    idx = [j for j,i in enumerate(seq) if call(i) in decoders]
    assert [call(seq[j]) for j in idx] == expected, "reader order"
    cursors = [seq[j-1] for j in idx]
    assert all(i.mnemonic == "lea" and i.op_str.startswith("rsi, [rsp + ") for i in cursors)
    assert len({i.op_str for i in cursors}) == 1
    for j in idx:
        if call(seq[j]) == 0x2d10310:
            continue
        load, cmp, jump = seq[j+1:j+4]
        assert load.mnemonic == "mov" and cmp.mnemonic == "cmp" and jump.mnemonic == "jne"
        assert load.operands[0].reg == cmp.operands[0].reg
        assert cmp.operands[1].imm == (4 if call(seq[j]) == 0x2d0f2e0 else 3)
    return cursors[0].op_str


pair = [0x2d0f8f0, 0x2d0f2e0]
triple = [0x2d10310, 0x2d0f2e0, 0x2d0f5a0]
for a in (0x2cffd50, 0x2d00290, 0x2d009f0, 0x2d018b0, 0x2d062f0, 0x2d087e0):
    print(hex(a), check_chain(list(decode(a).values()), pair if a < 0x2d062f0 else triple))

a, pc = 0x2cffd50, 0x2cffee1
pos = offset(text, a, fde[a][0]-a)
bad = bytearray(b[pos:pos+fde[a][0]-a])
struct.pack_into("<i", bad, pc-a+1, 0x2d0f5a0-pc-5)
try:
    check_chain(list(md.disasm(bad, a)), pair)
except AssertionError as err:
    assert str(err) == "reader order"
    print("PASS rejected redirected call at", hex(pc), "to 0x2d0f5a0")
else:
    raise AssertionError("accepted redirected reader")

body = decode(0x2d0f2e0)
for pc, expected in {
    0x2d0f30b: "test r15, r15",
    0x2d0f30e: "je 0x2d0f33a",
    0x2d0f325: "jne 0x2d0f3de",
    0x2d0f32b: "mov qword ptr [r14], 1",
    0x2d0f332: "mov qword ptr [r14 + 8], 0",
    0x2d0f33a: "mov qword ptr [rbx], 4",
    0x2d0f45b: "mov qword ptr [r14], 1",
    0x2d0f462: "mov qword ptr [r14 + 8], 0",
    0x2d0f4ef: "call 0x25fa840",
    0x2d0f4f4: "mov qword ptr [r14], rax",
    0x2d0f4f7: "mov qword ptr [r14 + 8], rdx",
    0x2d0f520: "mov qword ptr [rbx], 3",
}.items():
    actual = body[pc].mnemonic + " " + body[pc].op_str
    assert actual == expected, actual
    print(hex(pc), actual)
