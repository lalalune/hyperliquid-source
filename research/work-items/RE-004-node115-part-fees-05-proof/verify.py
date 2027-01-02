# SPDX-License-Identifier: MIT
"""Offline #115 quantity split, from the repository root."""
import hashlib
import io
import itertools
import json
import platform
import subprocess
from collections import Counter
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("enable assertions")
packet = Path(__file__).resolve().parent
src = Path("src/node115-fee-failure-selection")
out = Path("work/f5proof")
out.mkdir(exist_ok=True)
target = Path("artifacts/node/115/hl-node")
sha = lambda data: hashlib.sha256(data).hexdigest()
digest = sha(target.read_bytes())
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("Linux x86-64 node #115", digest, "base", (packet / "base").read_text().strip())
print("Python", platform.python_version(), "capstone", cs.__version__, "pyelftools", elftools.__version__)
for f in [src / "lib.rs", src / "partition.rs"]:
    print(sha(f.read_bytes()), f)
stream = target.open("rb")
elf = ELFFile(stream)
eh = elf.get_section_by_name(".eh_frame")
frames = CallFrameInfo(io.BytesIO(eh.data()), eh.data_size, eh["sh_addr"],
                       elf.get_dwarf_info().structs, for_eh_frame=True)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
rows, bodies = {}, {}
adapter = 0x3ebfdb0
for start, end, record in [
    (adapter, 0x3ec0251, 0xe6d294), (0x3b91980, 0x3b91a28, 0xe3f03c),
    (0x3b88a60, 0x3b88f90, 0x123f87c), (0x371fb10, 0x371fdae, 0x1201824),
    (0x5bbd780, 0x5bbd791, 0xfd7bf4)
]:
    fde = frames._parse_entry_at(record - eh["sh_addr"])
    assert (fde["initial_location"], fde["address_range"]) == (start, end-start)
    stream.seek(next(elf.address_offsets(start, end-start)))
    bodies[start] = stream.read(end-start)
    body = list(md.disasm(bodies[start], start))
    assert sum(i.size for i in body) == end-start
    starts = {i.address for i in body}
    jumps = [i for i in body if i.group(cs.CS_GRP_JUMP)]
    assert all(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts for i in jumps)
    rows.update((i.address, i) for i in body)
    print(f"FDE {record:x} [{start:x},{end:x}) bytes={end-start} rows={len(body)} internal jumps={len(jumps)}")


def ins(i):
    return (i.mnemonic + " " + i.op_str).strip()


def check(va, expected, data=None):
    i = rows[va] if data is None else next(md.disasm(data, va))
    assert ins(i) == expected, (hex(va), ins(i), expected)


def reject(label, action):
    try:
        action()
    except AssertionError:
        print("rejected", label)
        return
    raise RuntimeError("accepted " + label)


for a, b in [(0x3ebfdc1, 0x3ebfe1a), (0x3ebfefa, 0x3ebfeff),
             (0x3ebffa2, 0x3ec0044), (0x3ec008d, 0x3ec00ad),
             (0x3ec00cd, 0x3ec015c), (0x5bbd780, 0x5bbd791),
             (0x3b9199d, 0x3b919a7), (0x3b919d3, 0x3b919d8),
             (0x3b88a74, 0x3b88a77), (0x3b88aae, 0x3b88afb),
             (0x3b88b86, 0x3b88b9b), (0x3b88c0b, 0x3b88c87),
             (0x371fb24, 0x371fb6d), (0x371fbb0, 0x371fbbd)]:
    while a < b:
        i = rows[a]
        print(f"{a:x} {i.bytes.hex()} {ins(i)}")
        a += i.size
    assert a == b

for a, expected in {
    0x3ebfdcc: "mov qword ptr [rsp + 0x38], rsi",
    0x3ebfdd1: "mov qword ptr [rsp + 0x48], r8",
    0x3ebfdd6: "mov rbp, qword ptr [r15 + 0x20]",
    0x3ebfdde: "movzx r13d, byte ptr [r15 + 0x38]",
    0x3ec0000: "mov qword ptr [rsp], rsi",
    0x3ec008d: "mov qword ptr [rsp + 0x140], rbp",
    0x3ec00cd: "mov qword ptr [rsp + 0xe0], rbp",
    0x3ec00a5: "mov byte ptr [rsp + 0x158], r13b",
    0x3ec00e5: "mov byte ptr [rsp + 0xf8], r13b",
    0x3ec0105: "lea rax, [rsp + 0x38]", 0x3ec0112: "mov rax, rsp",
    0x3ec011d: "lea rcx, [rsp + 0x40]", 0x3ec014f: "lea rsi, [rsp + 0x98]",
    0x3b88c15: "mov rcx, qword ptr [r12 + 0x78]",
    0x3b88c1a: "mov rdx, qword ptr [r12 + 0x80]",
    0x3b88c66: "mov rsi, qword ptr [rcx]", 0x3b88c69: "mov rcx, qword ptr [rdx]",
    0x3b88c6c: "mov r8, qword ptr [rdx + 8]",
    0x371fb2c: "mov rsi, qword ptr [rdi + 0x30]",
    0x371fb30: "mov rcx, qword ptr [rdi + 0x38]",
    0x371fb34: "mov rdi, qword ptr [rdi + 0x40]",
    0x371fb66: "mov rcx, qword ptr [rdi]", 0x371fb69: "mov r8, qword ptr [rdi + 8]",
    0x3ebfde9: "cmp rax, qword ptr [r15 + r13*8 + 0x28]",
    0x3ebfdee: "seta r9b", 0x3ebfdf2: "setb r10b", 0x3ebfdf9: "cmovne r10d, r9d",
    0x3ebfe00: "je 0x3ebfe0e", 0x3ebfe0e: "shr rsi, 1",
    0x3ebfe11: "cmp rsi, r8", 0x3ebfe14: "jae 0x3ebffa2",
    0x3ebfefa: "call 0x3876290", 0x3ebffa2: "test dl, dl",
    0x3ebffa4: "je 0x3ebffc8", 0x3ebffb3: "call 0x5bbd780",
    0x3ebffc8: "test rcx, rcx", 0x3ebffcb: "je 0x3ebfe1a",
    0x3ebffd1: "shr rcx, 1", 0x3ebffe2: "mov rax, qword ptr [rax + 0x208]",
    0x3ebffec: "shr rcx, 1", 0x3ebffef: "cmp rcx, rax", 0x3ebfff2: "cmovbe rcx, rax",
    0x3ec0018: "ja 0x3ec021e", 0x3ec0029: "sub rcx, rdx",
    0x3ec002c: "jb 0x3ec0237", 0x3ec0032: "shr rcx, 1",
    0x3ec0035: "add rcx, rdx", 0x3ec0038: "jb 0x3ec0244",
    0x3ec0041: "add rsi, r14", 0x3ec0157: "call 0x3b91980",
    0x3b919d3: "call 0x3b88a60", 0x3b88c7d: "xor edx, edx",
    0x371fb52: "sub rsi, qword ptr [rcx]", 0x371fbb0: "mov edx, 1",
    0x3b88c82: "call 0x3ebfdb0", 0x371fbb8: "call 0x3ebfdb0",
}.items():
    check(a, expected)
for va, offset, reg in [
    (0x3ec010a, 0xa8, "rax"), (0x3ec0115, 0xb0, "rax"), (0x3ec0122, 0xb8, "rcx"),
    (0x3ec013a, 0x110, "rax"), (0x3ec0142, 0x118, "rcx"),
    (0x3ebfffb, 0x40, "rcx"), (0x3ec0095, 0x148, "rdx"), (0x3ec009d, 0x150, "rcx"),
    (0x3ec00d5, 0xe8, "rcx"), (0x3ec00dd, 0xf0, "rax"), (0x3ec00ed, 0x98, "rsi"),
    (0x3ec00fd, 0xa0, "rax"), (0x3ec012a, 0x100, "r14"), (0x3ec0132, 0x108, "rsi")
]:
    check(va, f"mov qword ptr [rsp + {offset:#x}], {reg}")
for va, operand, dest in [(0x3b88b86, 1, 0x371fb10), (0x3ebffd6, 0, 0x64e4e70)]:
    i = rows[va]
    assert va + i.size + i.operands[operand].mem.disp == dest
slot = subprocess.check_output(["readelf", "-Wr", target], text=True)
rel, = [line.split() for line in slot.splitlines() if line.startswith("00000000064e4e70 ")]
assert rel[2:] == ["R_X86_64_RELATIVE", "5bbc210"]
print(*rel)
del slot

for va, pos, bit, expected, label in [
    (0x3ebfe14, 1, 4, "jae 0x3ebffa2", "minimum jae -> ja"),
    (0x3ebfff2, 2, 1, "cmovbe rcx, rax", "capacity max -> min"),
    (0x3ec00d5, 4, 8, "mov qword ptr [rsp + 0xe8], rcx", "right low overwrites bound pointer"),
]:
    corrupt = bytearray(rows[va].bytes)
    corrupt[pos] ^= bit
    reject(label, lambda: check(va, expected, corrupt))

peer = packet.parent / "RE-004-fees-scale-jobs"
source = (peer / "bodies.bin").read_bytes()
records = json.loads((peer / "census.json").read_text())["records"]
symbols = set()
for base, site in [(0x3b88a60, 0x3b88c82), (0x371fb10, 0x371fbb8)]:
    r, = [r for r in records if r["start"] == base]
    raw = bodies[base]
    off = r["source_offset"]
    obj = source[off:off+len(raw)]
    assert sha(raw) == r["target_body_sha256"] and len(obj) == len(raw)
    delta = {j for j, (x, y) in enumerate(zip(raw, obj)) if x != y}
    reloc = {i for f in r["relocations"] for i in range(f["offset"], f["offset"]+f["width"])}
    assert not delta - reloc
    k = site - base
    field, = [f for f in r["relocations"] if f["offset"] == k+1]
    assert (field["kind"], field["width"], field["addend"]) == (4, 4, -4)
    symbols.add(field["symbol"])
    print(f"peer {base:x} raw diff {len(delta)}/{len(raw)} in {len(reloc)} field bytes",
          f"PLT32 +{k+1} A=-4 {obj[k:k+5].hex()} vs {raw[k:k+5].hex()}",
          "symbol SHA256", sha(field["symbol"].encode()))
assert len(symbols) == 1

def run(*args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs)

print(run("rustc", "+1.95.0", "-V").strip())
common = ["--offline", "--locked", "-j2", "--manifest-path", src/"Cargo.toml", "--target-dir", out]
for flags in [[], ["--release"]]:
    log = run("cargo", "+1.95.0", "test", "--quiet", *common, *flags)
    print("test", flags, next(line.split("; finished")[0] for line in log.splitlines()
                               if line.startswith("test result:")))
run("cargo", "+1.95.0", "rustc", "--quiet", *common, "--release", "--lib", "--", "--emit=obj,link")
lib = "node115_fee_failure_selection"
release = out/"release"
obj, = (release/"deps").glob(lib+"-*.o")
with obj.open("rb") as f:
    unit = ELFFile(f)
    symbol, = [s for s in unit.get_section_by_name(".symtab").iter_symbols()
               if "SearchRange9partition" in s.name and s["st_info"]["type"] == "STT_FUNC"]
    idx = symbol["st_shndx"]
    begin = symbol["st_value"]
    code = unit.get_section(idx).data()[begin:begin+symbol["st_size"]]
    refs = [r for section in unit.iter_sections() if section["sh_type"] in ("SHT_REL", "SHT_RELA")
            and section["sh_info"] == idx for r in section.iter_relocations()
            if begin <= r["r_offset"] < begin+len(code)]
    inst = list(md.disasm(code, 0))
    assert sum(i.size for i in inst) == len(code) and not refs
    assert all(not i.group(cs.CS_GRP_CALL) for i in inst)
    assert all(i.operands[0].imm in {x.address for x in inst} for i in inst if i.group(cs.CS_GRP_JUMP))
    print("SearchRange::partition", len(code), "bytes, 0 text relocations, 0 calls", code.hex())
    print("compiled", [(hex(i.address), ins(i)) for i in inst if i.mnemonic in ("shr", "cmovbe")])
run("rustc", "+1.95.0", "--edition=2024", "-O", packet/"probe.rs",
    "--extern", f"{lib}={release}/lib{lib}.rlib", "-L", f"dependency={release}/deps", "-o", out/"probe")

# Independent equations for the checked normal edges. Wide sums avoid u64 overflow.
def expected(a, b, lo, hi, d, budget, minimum, bound, flag, cap):
    if a > b or lo > hi:
        raise ValueError("inverted range")
    if (bound > hi if d else bound < lo):
        return "P"
    if b-a < 2*minimum or (not flag and not budget):
        return "S"
    cut, pivot = (a+b)//2, (lo+hi)//2
    child = cap if flag and budget < 2*(cap+1) else budget//2
    return f"D {a} {cut} {lo} {pivot} {d} {child} {minimum} {cut} {b} {pivot} {hi} {d} {child} {minimum}"


def cases():
    m = (1 << 64)-1
    for (a,b), (lo,hi), d, budget, minimum, (flag,cap) in itertools.product(
        [(0,0), (1,2), (17,22), (17,23), (m-7,m), (0,m)],
        [(0,m), (m-9,m), (8,8), (3,7)], range(2), [0,1,5,6,m], [1,3,m],
        [(0,0), (1,1), (1,3), (1,m)]):
        for bound in sorted({0, max(lo-1,0), lo, hi, min(hi+1,m), m}):
            yield a,b,lo,hi,d,budget,minimum,bound,flag,cap


inputs = list(cases())
actual = run(out/"probe", input="".join(" ".join(map(str,c))+"\n" for c in inputs)).splitlines()
for c, result in zip(inputs, actual, strict=True):
    assert expected(*c) == result, (c, result, expected(*c))
print("Rust vs static equations", len(inputs), dict(sorted(Counter(r[0] for r in actual).items())))
