"""Static #115 comparison for nonnegative, unclamped base products and bypass."""
import hashlib
import subprocess
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

START, END = 0x44896F0, 0x448A362
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
target = Path("artifacts/node/115/hl-node")
if hashlib.sha256(target.read_bytes()).hexdigest() != SHA:
    raise ValueError("wrong target")
print("RE-004 #3913 node115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
with target.open("rb") as f:
    elf = ELFFile(f)
    dwarf = elf.get_dwarf_info()
    s = dwarf.eh_frame_sec
    frames = CallFrameInfo(s.stream, s.size, s.address, dwarf.structs, True)
    h = frames._parse_entry_at(0x12A56F4 - s.address).header
    if (h.initial_location, h.address_range) != (START, END - START):
        raise ValueError("FDE")
    f.seek(next(elf.address_offsets(START, END - START)))
    body = f.read(END - START)

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {i.address: i for i in md.disasm(body, START)}
if sum(i.size for i in ins.values()) != END - START:
    raise ValueError("partial decode")
edges = []
for i in ins.values():
    if i.group(cs.CS_GRP_JUMP):
        if i.operands[0].type != cs.CS_OP_IMM or i.operands[0].imm not in ins:
            raise ValueError(hex(i.address))
        edges.append((i.address, i.operands[0].imm))
print("FDE 0x12a56f4", hex(START), hex(END), len(ins), "instructions", len(edges), "jump edges")
for a in (0x448971b, 0x44897ee, 0x44897f1, 0x44897f7, 0x4489847, 0x4489862,
          0x4489912, 0x4489924, 0x4489927, 0x448992d, 0x4489931, 0x448998e,
          0x44899d5, 0x44899db, 0x44899df, 0x44899e2, 0x44899e5, 0x4489b38,
          0x4489b71, 0x4489d52, 0x4489d83, 0x4489e55, 0x4489e5a):
    i = ins[a]
    print(hex(a), i.bytes.hex(), i.mnemonic, i.op_str)


def guard(data):
    if len(data) != 0xC72:
        raise ValueError("truncated body")
    a = 0x4489927
    j = next(md.disasm(data[a - START:], a))
    if j.mnemonic != "ja" or j.operands[0].imm != 0x44899df:
        raise ValueError("unsigned strict bypass required")


guard(body)
bad = bytearray(body)
bad[0x4489928 - START] = 0x83  # ja -> jae
try:
    guard(bad)
except ValueError as err:
    print("rejected 0x4489927 jae:", err)
else:
    raise RuntimeError("mutant survived")

cap = ins[0x4489847].operands[1].imm
magic = ins[0x4489912].operands[1].imm
shift = ins[0x4489e5a].operands[1].imm
# Rates keep the fallthrough product in [0, i64::MAX/100].
cases = []
for center in (cap, 184467440737100000, 2**62, 9223372036854770000):
    for n in range(center - 1024, center + 1025):
        for rate in (0.0, 0.25, 0.5):
            pre = n if n > cap else int(float(n) * rate)
            cases.append((n, rate, pre * magic >> (64 + shift)))

work = Path("work/f09")
work.mkdir(parents=True, exist_ok=True)
out = work / "target"
subprocess.run(["cargo", "+1.95.0", "build", "-j2", "--locked", "--offline",
                "--target-dir", out, "--manifest-path", "src/node115-fees/Cargo.toml"], check=True)
probe = work / "probe"
subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-L", f"dependency={out}/debug/deps",
                "--extern", f"node115_fees={out}/debug/libnode115_fees.rlib", "-o", probe, "-"],
               input="""
use node115_fees::credit::compute_fill_fee_triple;
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let (n, r) = line.split_once(' ').unwrap();
        println!("{}", compute_fill_fee_triple(n.parse().unwrap(), r.parse().unwrap(),
                                              false, false, None).1);
    }
}
""", text=True, check=True)
results = subprocess.check_output([probe], text=True,
                                  input="".join(f"{n} {r}\n" for n, r, _ in cases))
for (n, r, expected), actual in zip(cases, results.splitlines(), strict=True):
    if int(actual) != expected:
        raise ValueError((n, r, expected, actual))
    if n in (cap, cap + 1, 184467440737099999) and r == 0.25:
        print(n, r, "base", actual)
print(len(cases), "base results agree")
