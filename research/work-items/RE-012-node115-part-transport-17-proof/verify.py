"""Run from repository root with python3. Only the rebuilt Rust probe executes."""
import hashlib
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("assertions required")
packet = Path(__file__).resolve().parent
src = Path("src/node115-tcp-frame-plan")
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert hashlib.sha256(target.read_bytes()).hexdigest() == digest
print("node115", digest, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
print(sp.check_output(["readelf", "--version"], text=True).splitlines()[0])
stream = target.open("rb")
elf = ELFFile(stream)
text = elf.get_section_by_name(".text")
frames = elf.get_section_by_name(".eh_frame")


def read(va, n):
    offset, = elf.address_offsets(va, n)
    stream.seek(offset)
    data = stream.read(n)
    assert len(data) == n
    return data


# Both CIEs specify DW_EH_PE_pcrel | DW_EH_PE_sdata4 for FDE addresses.
cies = {0x103d604: "017a504c5200017810079b11244b051b1b", 0xca6ed8: "017a5200017810011b"}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ins = {}
for fde, start, end in [(0x1185f50, 0x2b788e0, 0x2b79e2e),
                        (0xcbca20, 0x15ed960, 0x15edb81),
                        (0x13cc9e0, 0x5c842e0, 0x5c843a9),
                        (0x13d42d4, 0x5cf1ee0, 0x5cf1fbb)]:
    size, back, delta, length = struct.unpack("<IIiI", read(fde, 16))
    assert frames["sh_addr"] <= fde < fde + size + 4 <= frames["sh_addr"] + frames["sh_size"]
    cie = fde + 4 - back
    prefix = bytes.fromhex(cies[cie])
    assert read(cie + 8, len(prefix)) == prefix
    assert fde + 8 + delta == start and start + length == end
    assert text["sh_addr"] <= start < end <= text["sh_addr"] + text["sh_size"]
    body = read(start, length)
    decoded = {i.address: i for i in md.disasm(body, start)}
    assert sum(i.size for i in decoded.values()) == length
    for i in decoded.values():
        if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type == capstone.CS_OP_IMM:
            assert i.operands[0].imm in decoded
    ins.update(decoded)
    print(f"fde {fde:x} {start:x}..{end:x} {len(decoded)} insns", hashlib.sha256(body).hexdigest())

relocs = sp.check_output(["readelf", "-rW", target], text=True).splitlines()
for slot, symbol in [(0x64e0f70, "15ed960"), (0x64e1438, "5cf1ee0"),
                     (0x64e1248, "clock_gettime@GLIBC_2.17")]:
    row, = [line.split() for line in relocs if line.startswith(f"{slot:016x} ")]
    assert (row[2:] == ["R_X86_64_RELATIVE", symbol] if slot != 0x64e1248 else
            row[2] == "R_X86_64_GLOB_DAT" and row[4] == symbol)
    print(*row)


def rip(a):
    i = ins[a]
    op = i.operands[-1]
    assert op.type == capstone.CS_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP
    return a + i.size + op.mem.disp


def edge(a, mnemonic, dest):
    i = ins[a]
    assert i.mnemonic == mnemonic and i.operands[0].imm == dest


def check_add(raw):
    i = next(md.disasm(raw, 0x5cf1ef8))
    if i.mnemonic != "add" or i.op_str != "r14, 0x38640900":
        raise ValueError("fallback add changed")
    return i.operands[1].imm


edge(0x2b78945, "je", 0x2b78c26)
edge(0x2b789a1, "jmp", 0x2b789da)
edge(0x2b799f0, "jbe", 0x2b79aa3)
edge(0x2b79a9e, "jmp", 0x2b79416)
delays = {}
for kind, load, conversion, sample, branch, fallback, call in [
    ("header", 0x2b78994, 0x2b78b1f, 0x2b78b37, 0x2b78b4d, 0x2b78d23, 0x2b78d2d),
    ("chunk", 0x2b79a91, 0x2b79549, 0x2b79561, 0x2b79577, 0x2b7960b, 0x2b79615)
]:
    delays[kind], = struct.unpack("<d", read(rip(load), 8))
    assert rip(conversion) == 0x64e0f70 and rip(call) == 0x64e1438
    assert ins[conversion].mnemonic == ins[call].mnemonic == "call"
    edge(sample, "call", 0x5c842e0)
    delay_reg = "r15" if kind == "header" else "r13"
    pc = sample + ins[sample].size
    for expected_op in ["mov r14, rax", f"add r14, {delay_reg}", "seto al",
                        f"test {delay_reg}, {delay_reg}", "sets cl", "xor cl, al"]:
        i = ins[pc]
        assert f"{i.mnemonic} {i.op_str}" == expected_op
        pc += i.size
    assert pc == branch
    edge(branch, "jne", fallback)
assert delays == {"header": 40, "chunk": 20}
edge(0x5cf1ef0, "call", 0x5c842e0)
edge(0x5cf1eff, "jo", 0x5cf1f6e)
assert rip(0x5c842ed) == 0x64e1248
assert read(rip(0x5cf1f6e), 40) == b"overflow when adding duration to instant"
raw = ins[0x5cf1ef8].bytes
extra = check_add(raw)
bad = bytearray(raw)
bad[-4] ^= 1
try:
    check_add(bad)
except ValueError as e:
    print("rejected", bad.hex(), e)
else:
    raise AssertionError("accepted altered fallback duration")
print(delays, "fallback", extra)

# Compact raw excerpts. The complete decoded bodies are bound above.
for lo, hi in [(0x2b78941, 0x2b78945), (0x2b78994, 0x2b789a1),
               (0x2b78adf, 0x2b78adf), (0x2b78b17, 0x2b78b5e),
               (0x2b78bb6, 0x2b78bbe), (0x2b78d23, 0x2b78d2d),
               (0x2b799ed, 0x2b799f0), (0x2b79a91, 0x2b79a9e),
               (0x2b79504, 0x2b79504), (0x2b79541, 0x2b79588),
               (0x2b795de, 0x2b795e6), (0x2b7960b, 0x2b79615),
               (0x15ed960, 0x15ed968), (0x15eda39, 0x15eda77),
               (0x15edae7, 0x15edb2e), (0x15edb56, 0x15edb6d),
               (0x5c842ed, 0x5c84305), (0x5cf1eeb, 0x5cf1f09),
               (0x5cf1f4c, 0x5cf1f50), (0x5cf1f6e, 0x5cf1f81)]:
    for a, i in ins.items():
        if lo <= a <= hi:
            print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

# Mathematical oracle with unbounded sums, normalized samples only.
limit = 2**63 - 1
cases = ["0 0 0 0 0", "chunk 0 0", "chunk 4000001 4000001"]
expected = ["0 bypass"] * len(cases)
for mode in ["1", "255", "chunk"]:
    d = int(delays["chunk" if mode == "chunk" else "header"])
    for first in [-2**63, -1, 0, limit-d, limit-d+1, limit]:
        for second in [limit-extra, limit-extra+1, limit]:
            request = "chunk 4000001 4000000" if mode == "chunk" else mode
            cases.append(f"{request} {first} 999999999 {second} 17")
            if first + d <= limit:
                expected.append(f"1 {first+d} 999999999")
            elif second + extra <= limit:
                expected.append(f"2 {second+extra} 17")
            else:
                expected.append("2 overflow")

rust = ["rustc", "+1.95.0"]
print(sp.check_output(rust + ["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    for opt in ("0", "3"):
        lib = Path(tmp) / "libnode115_tcp_frame_plan.rlib"
        exe = Path(tmp) / "probe"
        flags = rust + ["--edition=2021", "-C", "opt-level=" + opt]
        sp.run(flags + ["--crate-type=rlib", "--crate-name=node115_tcp_frame_plan",
                        src / "lib.rs", "-o", lib], check=True)
        sp.run(flags + [packet / "probe.rs", "--extern", f"node115_tcp_frame_plan={lib}",
                        "-o", exe], check=True)
        out = sp.check_output([exe], input="\n".join(cases)+"\n", text=True)
        assert out.splitlines() == expected, out
        print(f"opt={opt} matched {len(cases)}/{len(cases)}", hashlib.sha256(out.encode()).hexdigest())
