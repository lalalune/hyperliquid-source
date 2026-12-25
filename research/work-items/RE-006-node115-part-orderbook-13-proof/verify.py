"""Static #115 trace and differential test. Run at the repository root."""
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile
from elftools.elf.descriptions import describe_reloc_type

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

if not __debug__:
    raise RuntimeError("requires assertions")
packet = Path(__file__).parent
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = target.read_bytes()
assert sha256(data).hexdigest() == digest
print(digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
with target.open("rb") as f:
    section = ELFFile(f).get_section_by_name(".text")
    delta = section["sh_offset"] - section["sh_addr"]
ends = {r["start"]: r["end"] for r in eh_frame_records(data)[1]}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(start, size):
    assert ends[start] == start + size
    code = data[start+delta:start+delta+size]
    ins = list(md.disasm(code, start))
    assert sum(i.size for i in ins) == size
    addresses = {i.address for i in ins}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in addresses
    print(f"FDE {start:#x}..{ends[start]:#x}", len(ins), sha256(code).hexdigest())
    return ins


def check(i, expected):
    print(f"{i.address:x}", i.bytes.hex(), i.mnemonic, i.op_str)
    assert i.mnemonic + " " + i.op_str == expected, expected


def edge(ins, k, op):
    dest = ins[k].operands[0].imm
    check(ins[k], f"{op} {dest:#x}")
    return next(n for n, v in enumerate(ins) if v.address == dest)


def call(ins, dest):
    i, = [k for k, v in enumerate(ins) if v.mnemonic == "call" and v.op_str == hex(dest)]
    assert dest in ends
    check(ins[i], f"call {dest:#x}")
    return i


def copies(seq, src, dst, origins):
    """Propagate byte origins across the two straight-line copy blocks."""
    regs, result = {}, {}
    for i in seq:
        a, b = i.operands
        assert i.mnemonic in ("movups", "movaps", "mov", "xorps")
        if i.mnemonic == "xorps":
            assert a.reg == b.reg
            regs[a.reg] = ["zero"] * a.size
        elif a.type == cs.CS_OP_REG:
            assert b.type == cs.CS_OP_MEM and i.reg_name(b.mem.base) == src and not b.mem.index
            regs[a.reg] = [origins.get(b.mem.disp+n) for n in range(b.size)]
        else:
            assert i.reg_name(a.mem.base) == dst and not a.mem.index
            assert len(regs[b.reg]) == a.size
            result.update(enumerate(regs[b.reg], a.mem.disp))
    return result


def take(start, secondary):
    ins = decode(start, 779)
    k = call(ins, secondary)
    check(ins[9], "mov rbx, rdi")
    check(ins[k-2], "lea rdi, [rsp + 0x28]")
    check(ins[k+1], "cmp byte ptr [rsp + 0x30], 2")
    hit = edge(ins, k+2, "jne")
    end = edge(ins, hit+14, "jmp")
    check(ins[end], "mov rax, rbx")
    out = copies(ins[hit:hit+14], "rsp", "rbx", dict(enumerate(range(88), 40)))
    assert [out[n] for n in range(104)] == ["zero"]*16 + list(range(88))
    return out


def finish(start, count, out):
    ins = decode(start, 955 if count else 750)
    k = call(ins, 0x5a10250 if count else 0x5a10560)
    check(ins[k-3], "lea rdi, [rsp + 0x10]" if count else "mov rdi, rsp")
    check(ins[k+1], "cmp dword ptr [rsp + 0x10], 1" if count else "cmp dword ptr [rsp], 1")
    hit = edge(ins, k+2, "jne")
    stack = {n+(16 if count else 0): v for n, v in out.items()}
    mem = copies(ins[hit:hit+14], "rsp", "rsp", stack)
    base = 0x90 if count else 0x100
    assert [mem[base+n] for n in range(96)] == ["zero"]*8 + list(range(88)), "record provenance"
    print(f"tag=0 record[0:88] -> rsp+{base+8:#x}")
    j = hit+14
    if not count:
        check(ins[j], "lea rsi, [rsp + 0x108]")
        check(ins[j+1], "lea rdx, [r12 + 0x90]")
        check(ins[j+2], "cmp qword ptr [rsp + 0x100], 1")
        assert edge(ins, j+3, "jne") == call(ins, 0x51821b0)-1
        assert call(ins, 0x5182640) == j+5
        return
    for n, op in enumerate(["movzx ebx, byte ptr [rsp + 0x90]", "lea rax, [rsp + 0x98]",
                            "lea rcx, [rsp + 0xa8]", "test bl, 1", "cmovne rcx, rax"]):
        check(ins[j+n], op)
    assert mem[ins[j+2].operands[1].mem.disp] == 16
    magic = ins[j+5].operands[1].imm
    check(ins[j+5], f"movabs rax, {magic:#x}")
    check(ins[j+6], "mul qword ptr [rcx]")
    check(ins[j+7], "shr rdx, 0xb")
    check(ins[j+8], f"cmp rdx, qword ptr [r12 + {count:#x}]")
    fail = edge(ins, j+9, "jae")
    assert ins[fail+6].mnemonic == "call" and ins[fail+7].mnemonic == "ud2"
    check(ins[j+10], "imul rbp, rdx, 0x510")
    check(ins[j+11], f"add rbp, qword ptr [r12 + {count-8:#x}]")
    check(ins[j+14], "call 0x44e0810")
    check(ins[j+15], "test bl, 1")
    alt = edge(ins, j+16, "je")
    assert call(ins, 0x5181da0) == alt+3
    check(ins[alt+1], "lea rsi, [rsp + 0x98]")
    check(ins[alt+2], "mov rdx, rbp")
    assert call(ins, 0x5182b60) == j+20
    return magic, ins[j+7].operands[1].imm, b"".join(i.bytes for i in ins[j+5:j+8])


out = take(0x5a10250, 0x5a11b80)
rule = finish(0x5a17dd0, 0x7d0, out)
assert finish(0x5a18190, 0x1340, out) == rule
out = take(0x5a10560, 0x5a11970)
finish(0x5a18550, None, out)
finish(0x5a18840, None, out)

# Corrupt the actual take result provenance, without changing any code.
bad = out.copy()
bad[32], bad[33] = bad[33], bad[32]
try:
    finish(0x5a18550, None, bad)
except AssertionError as error:
    assert error.args == ("record provenance",)
    print("REJECT swapped secondary bytes 16/17")
else:
    raise ValueError("accepted corrupt trace")


def run(*args, stdin=None):
    return subprocess.run(args, check=True, text=True, input=stdin, stdout=subprocess.PIPE).stdout


def compare_object(obj):
    with obj.open("rb") as f:
        elf = ELFFile(f)
        idx, = [n for n, s in enumerate(elf.iter_sections())
                if s.name.startswith(".text.") and "prepare_secondary" in s.name]
        body = elf.get_section(idx).data()
        print("prepare_secondary", len(body), body.hex())
        reloc = elf.get_section_by_name(".rela" + elf.get_section(idx).name)
        assert reloc["sh_info"] == idx
        symbols = elf.get_section(reloc["sh_link"])
        r, = reloc.iter_relocations()
        name = symbols.get_symbol(r["r_info_sym"]).name
        kind = describe_reloc_type(r["r_info_type"], elf)
        print(hex(r["r_offset"]), kind, name, r["r_addend"])
        assert kind == "R_X86_64_GOTPCREL" and name.endswith("__rust_dealloc")
        ins = list(md.disasm(body, 0))
        helper, = [i for i in ins if i.mnemonic == "call"]
        assert helper.address + helper.disp_offset == r["r_offset"]
        code, = [n for n, i in enumerate(ins) if i.mnemonic == "movabs"]
        check(ins[code+1], "mul qword ptr [rsi + 0x10]")
        check(ins[code+3], "cmp rdx, r9")
        assert ins[code+4].mnemonic == "jae"
        raw = b"".join(i.bytes for i in ins[code:code+3])
        original = rule[2]
        assert ins[code].operands[1].imm == rule[0] and ins[code+2].operands[1].imm == rule[1]
        print("movabs/mul/shr target", original.hex(), "rust", raw.hex(),
              "lengths", len(original), len(raw), "raw unequal (including missing)",
              [n for n in range(max(len(raw), len(original))) if raw[n:n+1] != original[n:n+1]])


magic, shift, _ = rule
# For a = 10000q+r, q*excess + r*magic never carries into the quotient.
unit = 1 << (64+shift)
maximum = (1 << 64)-1
excess = 10000*magic - unit
assert 0 <= excess and maximum//10000 * excess + 9999*magic < unit
print("division by 10000 for all u64, excess", excess)
cases, expected = [], []
for asset in [0, 1, 9999, 10000, 10001, 19999, 20000, 2**63, maximum]:
    index = (asset * magic) >> (64+shift)
    for count in sorted({0, index, index+1}):
        cases.append(f"perp {asset} {count}")
        expected.append(f"perp {index}" if index < count else f"bound {index}")
    cases.append(f"spot {asset} 0")
    expected.append("spot")

rust = ["rustc", "+1.95.0"]
print(run(*rust, "-V").strip())
assert "x86_64-unknown-linux-gnu" in run(*rust, "-vV")
with tempfile.TemporaryDirectory(dir="work") as tmp:
    tmp = Path(tmp)
    obj = tmp/"finish.o"
    run(*rust, "--edition=2024", "--crate-name=node115_twap_finish", "--crate-type=lib",
        "-O", "--emit=obj", "-o", obj, "src/node115-twap-finish/src/lib.rs")
    compare_object(obj)
    run("cargo", "+1.95.0", "build", "--offline", "--locked", "-j2", "-q", "--lib",
        "--manifest-path", "src/node115-orderbook/Cargo.toml", "--target-dir", tmp)
    lib = tmp/"debug/libnode115_orderbook.rlib"
    run(*rust, "--edition=2024", packet/"bridge.rs", "--extern", f"node115_orderbook={lib}",
        "-L", f"dependency={tmp}/debug/deps", "-o", tmp/"bridge")
    actual = run(tmp/"bridge", stdin="\n".join(cases)+"\n").splitlines()
    assert len(actual) == len(cases)
    for case, got, want in zip(cases, actual, expected):
        print(case, "=>", got)
        assert got == want
    print("PASS", len(actual), "secondary continuations and sentinel rejections")
