"""Offline spot quantity proof. Run from the checkout root with assertions enabled."""
import csv
import hashlib
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

import capstone as cs
from elftools.elf.elffile import ELFFile
from elftools.elf.descriptions import describe_reloc_type

sys.path.insert(0, str(Path.cwd()))
from tools import twap_slice_115 as model

if not __debug__:
    raise RuntimeError("verification requires assertions")
packet = Path(__file__).parent
crate = Path("src/node115-twap-quantity")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = model.load_image(expected=digest)
print("node115", digest, "capstone", cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
base = 0x5a31640
peer = 0x5a32be0
slots = {s: v for s, k, v, sym in image.relocations() if k == 8 and sym == 0}


def body(start, size):
    assert image.exact_fde(start) == (start, start + size)
    pos = image.offset(start)
    raw = image.blob[pos:pos + size]
    code = {i.address: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in code.values()) == size
    for i in code.values():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in code
    print(f"FDE {start:#x}..{start+size:#x}", len(code), "instructions", hashlib.sha256(raw).hexdigest())
    return raw, code


def asm(i):
    return i.mnemonic + " " + i.op_str


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {asm(i)}")


def gate(code):
    # Follow both arms through quotient/remainder and the carry-based ceil.
    instructions = [
        "mov rax, rdi", "mul rbp", "seto cl", f"mov edx, {3000000000:#x}",
        "cmp rax, rdx", "seta al", "or al, cl", "je 0x5a3211a",
        f"cmp rdi, {1200000000:#x}", "ja 0x5a31e8a", f"mov eax, {1200000000:#x}",
        "xor edx, edx", "div edi", "mov ecx, eax", "jmp 0x5a31e91",
        f"mov edx, {1200000000:#x}", "xor ecx, ecx", "mov r8, qword ptr [rsp + 0x18]",
        "cmp rdx, 1", "sbb rcx, -1",
    ]
    at = 0x5a31e58
    for expected in instructions:
        assert asm(code[at]) == expected, (at, expected)
        at += code[at].size
    assert at == 0x5a31e9e


raw, code = body(base, 2937)
other, twin = body(peer, 2937)
gate(code)
rip = calls = 0
for a, i in code.items():
    j = twin[a - base + peer]
    assert i.size == j.size and i.mnemonic == j.mnemonic
    if i.bytes == j.bytes:
        continue
    if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM:
        calls += 1
        x, y = i.operands[0].imm, j.operands[0].imm
        assert x == y or (a, x, y) == (0x5a3218a, 0x5a13f70, 0x5a14c30)
        show(i)
        show(j)
    else:
        rip += 1
        assert cs.x86.X86_REG_RIP in i.regs_access()[0]
        assert i.disp_offset == j.disp_offset
        for ins in (i, j):
            # RIP-relative disp32, even when Capstone reports operand width.
            field = ins.bytes[ins.disp_offset:ins.disp_offset + 4]
            assert len(field) == 4 and int.from_bytes(field, "little", signed=True) == ins.disp
        off = i.disp_offset
        assert i.bytes[:off] == j.bytes[:off] and i.bytes[off+4:] == j.bytes[off+4:]
        assert a + i.disp == j.address + j.disp
print("peer raw differences", sum(x != y for x, y in zip(raw, other)), "/2937", rip, "RIP fields", calls, "rel32 calls")
for a, target in [(0x5a31a6b, 0x3c11290), (0x5a31d19, 0x63f0210),
                  (0x5a31d1f, 0x63effe0), (0x5a31d95, 0x63effe0)]:
    i = code[a]
    slot = a + i.size + i.disp
    assert i.mnemonic == "call" and slots[slot] == target
    image.exact_fde(target)
    show(i)
    print(f"  RELATIVE {slot:#x} -> {target:#x}")
facts = {
    0x5a31a2e: "mov rcx, qword ptr [rax + 0x30]", 0x5a31a37: "mov rcx, qword ptr [rax + 0x40]",
    0x5a31bed: "divsd xmm4, xmm1", 0x5a31bf7: "je 0x5a31e1c",
    0x5a31e21: "sub r12, rax", 0x5a31e24: "jb 0x5a32175", 0x5a31e2a: "sub rbp, rax",
    0x5a31f67: "cmovne rbp, rsi", 0x5a31f6e: "cmovae rbp, r12",
    0x5a31f75: "cmova rbp, rcx", 0x5a31f7c: "cmovb rbp, r8",
    0x5a31f85: "jae 0x5a320af", 0x5a320b2: "jmp 0x5a3211a",
    0x5a32103: "div rcx", 0x5a3210e: "mul rcx", 0x5a3211d: "je 0x5a32175",
    0x5a3213e: "mov qword ptr [rcx + 8], rbp", 0x5a32194: "mov qword ptr [rax], 2",
}
for a, i in code.items():
    if a in facts or 0x5a31e58 <= a < 0x5a31e9e:
        show(i)
for a, expected in facts.items():
    assert asm(code[a]) == expected
_, perp = body(0x5a305e0, 3202)
for a in (0x5a30ea4, 0x5a30eaa, 0x5a30eb5):
    show(perp[a])
assert perp[0x5a30ea4].operands[1].imm == 30000001 and perp[0x5a30eaa].mnemonic == "setae"
assert perp[0x5a30eb5].operands[1].imm == 12000000


def fixtures():
    path = packet.parent / "RE-006-twap-slice-115/cases.tsv"
    assert hashlib.sha256(path.read_bytes()).hexdigest() == "5afc6d48e6e94b6c7192fa370c5f4ba0e08a86b0927e6971404c8c807a590b9f"
    cases = {base: list(model.cases_for(2, 2800)), peer: list(model.cases_for(3, 2800))}
    rows = []
    for row in csv.DictReader(path.read_text().splitlines(), delimiter="\t"):
        addr = int(row["copy"], 16)
        if addr not in cases or row["outcome"] != "order":
            continue
        case = cases[addr][int(row["case"])]
        o = case.order
        values = (o.total, o.executed, o.counter, model.to_bits(o.float_duration()),
                  o.randomize, row["price"], max(0, model.unix_millis(case.now)), row["size"])
        rows.append(" ".join(map(str, values)))
    assert len(rows) == 715
    return "\n".join(rows) + "\n"


def inspect(obj):
    with obj.open("rb") as f:
        elf = ELFFile(f)
        section, = [s for s in elf.iter_sections() if s.name.startswith(".text.") and "plan_spot" in s.name]
        data = section.data()
        print("plan_spot", len(data), data.hex())
        reloc = elf.get_section_by_name(".rela" + section.name)
        symbols = elf.get_section(reloc["sh_link"])
        names = []
        for r in reloc.iter_relocations():
            s = symbols.get_symbol(r["r_info_sym"])
            name = s.name or elf.get_section(s["st_shndx"]).name
            names.append(name)
            print(hex(r["r_offset"]), describe_reloc_type(r["r_info_type"], elf), name, r["r_addend"])
        assert len(names) == 5 and "node115_twap_quantity4plan" in names[0]
        ops = {i.address: i for i in md.disasm(data, 0)}
        assert [asm(ops[a]) for a in (0x30, 0x33, 0x38, 0x3b, 0x3f, 0x4f, 0x5f)] == [
            "mul r15", "mov ecx, 0xb2d05e01", "cmp rax, rcx", "sbb rdx, 0",
            "jb 0x141", "cmp r15, 0x47868c00", "div r15d"]
        native = raw[0x5a31e58-base:0x5a31e74-base]
        built = data[0x2d:0x45]
        print("product gates native/built", native.hex(), built.hex(),
              "equal positions", sum(a == b for a, b in zip(native, built)),
              "of", min(len(native), len(built)), "overlapping bytes")
        for i in ops.values():
            if 0x2d <= i.address < 0x7c:
                show(i)


rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust + ["--version"], text=True).strip())
with TemporaryDirectory(dir="work") as tmp:
    out = Path(tmp)
    build = rust + ["--edition=2024", "-O", "--crate-type=lib", "--crate-name=node115_twap_quantity",
                    "--emit=obj,link", "--out-dir", tmp, str(crate / "lib.rs")]
    subprocess.run(build, check=True)
    with (out / "node115_twap_quantity.o").open("rb") as f:
        symbols = ELFFile(f).get_section_by_name(".symtab")
        print("base helper symbols", [s.name for s in symbols.iter_symbols()
                                      if "quantity4plan" in s.name or s.name in ("fma", "floor")])
    dependency = f"node115_twap_quantity={out}/libnode115_twap_quantity.rlib"
    build = rust + ["--edition=2024", "-O", "--crate-type=lib", "--crate-name=spot",
                    "--emit=obj,link", "--out-dir", tmp, "--extern", dependency, str(crate / "spot.rs")]
    subprocess.run(build, check=True)
    obj = out / "spot.o"
    first = obj.read_bytes()
    subprocess.run(build, check=True)
    assert first == obj.read_bytes()
    print("two identical objects", hashlib.sha256(first).hexdigest())
    inspect(obj)
    exe = out / "compare"
    subprocess.run(rust + ["--edition=2024", "-O", str(packet / "compare.rs"), "--extern",
                   dependency, "--extern", f"spot={out}/libspot.rlib", "-o", exe], check=True)
    rows = fixtures()
    print("fixture input", hashlib.sha256(rows.encode()).hexdigest())
    print(subprocess.check_output([exe], input=rows, text=True).strip())
    corrupt = rows.splitlines()[0].rsplit(" ", 1)[0] + " 0\n"
    result = subprocess.run([exe], input=corrupt, capture_output=True, text=True)
    assert result.returncode != 0 and "record 0:" in result.stderr
    print("corrupt first order size rejected", corrupt.strip())
