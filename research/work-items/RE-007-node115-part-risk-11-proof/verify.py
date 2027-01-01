"""Static #115 CFG/path comparison. Only the newly built Rust client runs."""
import hashlib
import itertools
import json
import platform
import struct
import subprocess
from collections import Counter
from pathlib import Path

import capstone
import elftools
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.elf.descriptions import describe_reloc_type

def _strict_object_pairs_262_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent.relative_to(Path.cwd())
source = Path("src/node115-margin-row/lib.rs")
target = Path("artifacts/node/115/hl-node")
scratch = Path("work/risk11")
scratch.mkdir(exist_ok=True, parents=True)
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert hashlib.sha256(target.read_bytes()).hexdigest() == digest
print(digest, platform.python_version(), capstone.__version__, elftools.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
M = (1 << 64) - 1
B, A, H, I = 0x38b5300, 0x38b54b0, 0x4524e40, 0x3cded00
starts = {A: 0x38b5592, B: 0x38b53e3}
code = {}
rows = {r["start"]: r for r in json.load(open("research/catalogue/byte-coverage.json"), object_pairs_hook=_strict_object_pairs_262_2234)["windows"]
        if r["start"] in (A, B, H, I)}

with target.open("rb") as f:
    elf = ELFFile(f)
    assert elf["e_machine"] == "EM_X86_64"
    sections = [s for s in elf.iter_sections() if s["sh_flags"] & 2 and s["sh_type"] != "SHT_NOBITS"]

    def read(va, size):
        s, = [s for s in sections if s["sh_addr"] <= va and va+size <= s["sh_addr"]+s["sh_size"]]
        f.seek(s["sh_offset"]+va-s["sh_addr"])
        data = f.read(size)
        assert len(data) == size
        return data

    for line in Path("work/index/node-115-fde.tsv").open():
        if not line.startswith("0x"):
            continue
        va, end, size, section, record, cie, *_ = line.split()
        start = int(va, 16)
        if start not in (A, B, H, I):
            continue
        addr = int(record, 16)
        length, back, delta, span = struct.unpack("<IIiI", read(addr, 16))
        assert length >= 12 and addr+4-back == int(cie, 16)
        assert read(int(cie, 16)+8, 16) == bytes.fromhex("017a504c5200017810079b11244b051b")
        assert addr+8+delta == start and start+span == int(end, 16) and section == ".text"
        body = read(start, span)
        r = rows[start]
        assert hashlib.sha256(body).hexdigest() == r["target_body_sha256"]
        print(va, end, record, "registered differences", span-r["raw_equal_bytes"],
              "relocation bytes", r["relocation_bytes"])
        ins = list(md.disasm(body, start))
        assert sum(x.size for x in ins) == span
        pcs = {x.address for x in ins}
        for x in ins:
            if x.mnemonic.startswith("j") and x.operands[0].type == capstone.CS_OP_IMM:
                assert x.operands[0].imm in pcs
            code[x.address] = x
    assert all(x in code for x in (A, B, H, I))

    def rip(x):
        mem = x.operands[-1].mem
        assert mem.base == X86_REG_RIP
        return x.address + x.size + mem.disp

    calls = {}
    for site in (0x38b5406, 0x38b5466, 0x38b55af):
        x = code[site]
        assert x.mnemonic == "lea" and x.op_str.startswith("rsi, ")
        pc = site+x.size
        if code[pc].op_str == "ebx, ebx":
            assert code[pc].mnemonic == "xor"
            pc += code[pc].size
        assert code[pc].mnemonic == "xor" and code[pc].op_str == "edi, edi"
        call = code[pc+code[pc].size]
        assert call.mnemonic == "call"
        calls[call.address] = (rip(x), rip(call))
    assert len(set(calls.values())) == 1
    loc, slot = next(iter(calls.values()))
    rel = [(o, a) for o, t, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if o in (loc, slot) and t == 8]
    assert len(rel) == 2 and dict(rel)[slot] == H
    _, size, line, col = struct.unpack("<QQII", read(loc, 24))
    file = read(dict(rel)[loc], size).decode()
    event = f"[0,{file},{line}]"
    print("RELATIVE", [(hex(o), hex(a)) for o, a in rel], event, "column", col)
    assert code[0x4524ea2].operands[0].imm == I
    assert [code[p].op_str for p in (0x4524e7e, 0x4524e81, 0x4524e8d)] == [
        "xmm0, xmmword ptr [rsi]", "eax, dword ptr [rsi + 0x10]", "edx, dil"]

for pc, x in sorted(code.items()):
    if (starts[B] <= pc < 0x38b5449 or 0x38b5466 <= pc < 0x38b54a7
            or starts[A] <= pc < 0x38b55d4 or 0x4524e7e <= pc <= 0x4524ea2):
        print(f"{pc:x} {x.bytes.hex()} {x.mnemonic} {x.op_str}".rstrip())

# Static path table. Branch predicates follow unsigned DIV, MUL high half,
# SUB borrow, and signed TEST in the above listing. No machine code runs.
def expected(second, n, b, c, fresh_b, fresh_c):
    if second and n >> 63:
        b, c = fresh_b, fresh_c
    product = (c*b) << 2
    base = min(n+n, M)
    diff = base-min(M, product)
    q = (n//b)//2
    value = max(diff, 0)//(b*6) if second else max(q-c, 0)
    predicates = {
        0x38b53e6: ("js", n >> 63), 0x38b53fb: ("jo", product > M),
        0x38b5404: ("jae", diff >= 0), 0x38b5429: ("je", max(diff, 0) < 2**32),
        0x38b548c: ("jno", product <= M), 0x38b549c: ("jb", base < M),
        0x38b559f: ("je", n < 2**32), 0x38b55ad: ("jae", q >= c),
        0x38b55d0: ("jb", q < c),
    }
    pc = starts[B if second else A]
    trace = ""
    for _ in range(48):
        x = code[pc]
        pc += x.size
        if x.mnemonic == "ret":
            return f"{value} {trace}"
        if x.mnemonic == "call":
            assert x.address in calls
            trace += event
        elif x.mnemonic.startswith("j"):
            name, take = ("jmp", True) if x.mnemonic == "jmp" else predicates[x.address]
            assert name == x.mnemonic
            if take:
                pc = x.operands[0].imm
        elif x.mnemonic in ("movzx", "mul", "sub"):
            op = x.operands[-1]
            if op.type == capstone.CS_OP_MEM:
                trace += {(-8, 1): "L", (-16, 8): "D"}[op.mem.disp, op.size]
    raise AssertionError("no RET")

cases = []
for second, b in itertools.product(range(2), range(1, 256)):
    for n in (0, 2*b-1, 2*b, 2**31-1, 2**31, 2**32-1, 2**32, M//2, M//2+1, M):
        threshold = n//(2*b)
        for c in (0, threshold, threshold+1, M//(4*b), M//(4*b)+1, M):
            cases.append((second, n, b, c, 256-b, 0))
            if second and n >> 63:
                cases.append((second, n, b, c, 256-b, M))
answers = [expected(*v) for v in cases]
print("paths", Counter(a.split()[1] for a in answers))
for v in ((0,1,1,1,3,2), (1,1,1,1,3,2), (1,2**63,1,1,3,0), (1,2**63,1,1,3,M)):
    print(v, expected(*v))

def run(*args, **kw):
    return subprocess.check_output(args, text=True, **kw)

rust = ["rustc", "+1.95.0"]
print(run(*rust, "-Vv").strip())
flags = ["--edition=2021", "-O", "-C", "overflow-checks=yes", "-C", "codegen-units=1"]
rlib = scratch/"librow.rlib"
exe = scratch/"trace"
run(*rust, *flags, "--crate-type=rlib", "--crate-name=node115_margin_row", source, "-o", rlib)
run(*rust, *flags, "--extern", f"node115_margin_row={rlib}", packet/"trace.rs",
    f"--emit=obj={exe}.o,link={exe}")
with open(f"{exe}.o", "rb") as obj:
    e = ELFFile(obj)
    print("probe .text.selected", e.get_section_by_name(".text.selected").data().hex())
    rs = e.get_section_by_name(".rela.text.selected")
    syms = e.get_section(rs["sh_link"])
    for r in rs.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        print(hex(r["r_offset"]), describe_reloc_type(r["r_info_type"], e),
              sym.name or e.get_section(sym["st_shndx"]).name, r["r_addend"])
inputs = "".join(" ".join(map(str, v))+"\n" for v in cases)
actual = run(exe, input=inputs).splitlines()
assert len(actual) == len(answers)
for v, a, b in zip(cases, actual, answers):
    assert a == b, (v, a, b)
print("matched", len(actual), hashlib.sha256("\n".join(actual).encode()).hexdigest())

# Corrupt a copy of the target Location, without changing the captured ELF.
with target.open("rb") as f:
    bad = bytearray(read(loc, 24))
bad[16] ^= 1
other = f"[0,{file},{struct.unpack_from('<I', bad, 16)[0]}]"
count = sum(a.replace(event, other) != b for a, b in zip(answers, actual))
assert count == sum("[" in a for a in actual) > 0
print("corrupt Location", other, count, "mismatches")

for name, before, after in [
    ("missing-reload", "let _ = row.leverage();", ""),
    ("stale-fields", "let base = match n.checked_mul(2)",
     "let fields = (row.leverage(), row.deduction()); let base = match n.checked_mul(2)"),
]:
    mutated = source.read_text()
    assert mutated.count(before) == 1
    mutated = mutated.replace(before, after)
    if name == "stale-fields":
        mutated = mutated.replace("second_finish(base, row.leverage(), row.deduction())",
                                  "second_finish(base, fields.0, fields.1)")
    path = scratch/f"{name}.rs"
    path.write_text(mutated)
    lib = scratch/f"lib{name}.rlib"
    run(*rust, *flags, "--crate-type=rlib", "--crate-name=node115_margin_row", path, "-o", lib)
    run(*rust, *flags, "--extern", f"node115_margin_row={lib}", packet/"trace.rs",
        "-o", scratch/name)
    wrong = run(scratch/name, input=inputs).splitlines()
    assert len(wrong) == len(actual)
    count = sum(a != b for a, b in zip(wrong, answers))
    values = sum(a.split()[0] != b.split()[0] for a, b in zip(wrong, answers))
    assert count and (values > 0) == (name == "stale-fields")
    print(name, count, "trace or result mismatches,", values, "numeric mismatches")
