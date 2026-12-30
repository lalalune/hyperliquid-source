"""Static #115 table/CFG checks and differential test of the local Rust crate."""
import collections
import hashlib
import platform
import struct
import subprocess
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
sha = lambda data: hashlib.sha256(data).hexdigest()
binary = Path("artifacts/node/115/hl-node")
source = Path("src/node115-two-span-projection/lib.rs")
out = Path("work/f27")
out.mkdir(exist_ok=True, parents=True)
with binary.open("rb") as f:
    digest = hashlib.file_digest(f, "sha256").hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "lib.rs", sha(source.read_bytes()), flush=True)
print(platform.python_version(), "capstone", cs.__version__, "elftools", elftools.__version__, flush=True)
f = binary.open("rb")
elf = ELFFile(f)
eh = elf.get_section_by_name(".eh_frame")
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, size):
    f.seek(next(elf.address_offsets(va, size)))
    return f.read(size)


def body(off, start, end):
    va = eh["sh_addr"] + off - eh["sh_offset"]
    raw = read(va, 16)
    length, back, disp, size = struct.unpack("<IIiI", raw)
    cie = va + 4 - back
    # Both observed CIEs use DW_EH_PE_pcrel | sdata4 for initial_location.
    assert read(cie + 8, 17).startswith((
        bytes.fromhex("017a5200017810011b"),
        bytes.fromhex("017a504c5200017810079b11244b051b1b")))
    assert length >= 12 and va + 8 + disp == start and size == end - start
    data = read(start, size)
    ins = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in ins.values()) == size
    print(f"FDE file {off:x} {raw.hex()} [{start:x},{end:x})", len(ins), sha(data), flush=True)
    return ins


def dump(ins):
    for i in ins:
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip(), flush=True)


leaf = body(0xcb4348, 0x152e360, 0x152e3d2)
fold = body(0xcb9224, 0x159a9e0, 0x159ab5c)
for caller, begin, site, after, borrow, carry in [
    (body(0xcb0644, 0x14f7200, 0x14f8469), 0x14f7fbe, 0x14f7fdc,
     0x14f7fe6, 0x14f83e9, 0x14f8442),
    (body(0x104a6b4, 0x14f9dd0, 0x14fabb0), 0x14fa66f, 0x14fa686,
     0x14fa692, 0x14fab1c, 0x14fab25),
]:
    seq = [i for a, i in caller.items() if begin <= a <= after + 8]
    dump(seq)
    for address, target in [(site, min(leaf)), (after, min(fold))]:
        call = caller[address]
        assert call.mnemonic == "call" and call.operands[0].imm == target
    assert seq[-4].op_str == "esi, esi" and seq[-4].mnemonic == "xor"
    assert seq[-2].op_str == "rax, r13" and seq[-2].mnemonic == "add"
    assert [i.operands[0].imm for i in seq if i.mnemonic == "jb"] == [borrow, carry]
    dump([caller[borrow], caller[carry]])

for code in (leaf, fold):
    for i in code.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in code
dump(leaf.values())
dump(fold.values())


def decode(base, raw):
    return tuple(base + d for d in struct.unpack("<4i", raw))


tables = []
for pc, expected in [(0x159aa09, (0x159aa1e, 0x159aa70, 0x159aa30, 0x159aa60)),
                     (0x159aab4, (0x159aacd, 0x159ab20, 0x159aae0, 0x159ab10))]:
    i = fold[pc]
    assert i.mnemonic == "lea" and i.reg_name(i.operands[1].mem.base) == "rip"
    base = pc + i.size + i.operands[1].mem.disp
    raw = read(base, 16)
    entries = decode(base, raw)
    print(f"table {base:x}", raw.hex(), *map(hex, entries), flush=True)
    assert entries == expected and all(a in fold for a in entries)
    tables.append(entries)
f.close()

MAX = 2**64 - 1


def model(lhs, rhs, head, count, slots, dispatch):
    if lhs < rhs:
        return "Err(InitialBorrow)"
    total = 0
    for k in range(head, head + count):
        row = slots[k % len(slots)]
        arm = dispatch[int(k >= len(slots))][row[0]]
        if arm in (0x159aa1e, 0x159aacd):
            value = row[3]
        elif arm in (0x159aa70, 0x159ab20):
            value = min(row[3], row[5])
        elif arm in (0x159aa30, 0x159aae0):
            delta = ((row[7] >> 24) & 255) - ((row[7] >> 16) & 255)
            if delta < 0:
                return "Err(ByteBorrow)"
            value = min(MAX, row[3] + delta + row[9])
        else:
            assert arm in (0x159aa60, 0x159ab10)
            value = row[2]
        total += value
        if total > MAX:
            return "Err(FoldCarry)"
    result = lhs - rhs + total
    return "Err(FinalCarry)" if result > MAX else f"Ok({result})"


# Swap two valid signed offsets in the second table, keeping all CFG targets valid.
corrupt = [tables[0], decode(base, raw[4:8] + raw[:4] + raw[8:])]
cases = []
for tag in range(4):
    for x, y, z in [(13, 5, 3), (3, MAX, 7), (MAX - 1, 0, 0), (1, 2, MAX)]:
        for lo, hi in [(0, 255), (255, 0), (7, 7), (3, 5)]:
            record = (tag, 99, 17, x, 88, y, 44, (hi << 24) | (lo << 16), 55, z)
            for other in (0, 1, MAX):
                pad = (0, 0, 0, other, 0, 0, 0, 0, 0, 0)
                for head, count in [(0, 0), (0, 1), (0, 2), (1, 1), (1, 2)]:
                    for lhs, rhs in [(0, 0), (3, 4), (MAX, 1), (9, 4)]:
                        cases.append((lhs, rhs, head, count, [record, pad]))

rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust + ["-V"], text=True).strip(), flush=True)
rlib = out / "libprojection.rlib"
subprocess.run(rust + ["--edition=2021", "-O", "--crate-name=projection",
                       "--crate-type=rlib", str(source), "-o", str(rlib)], check=True)
runner = out / "compare"
subprocess.run(rust + ["--edition=2021", "-O", "--extern", f"projection={rlib}",
                       "-", "-o", str(runner)], check=True, text=True, input=r'''
use std::io::Read;
fn main() {
    let mut input = std::io::stdin().lock();
    let mut buf = [0u8; 192];
    while input.read_exact(&mut buf).is_ok() {
        let field = |i: usize| u64::from_le_bytes(buf[i..i+8].try_into().unwrap());
        let records = [buf[32..112].try_into().unwrap(), buf[112..].try_into().unwrap()];
        println!("{:?}", projection::projected_total(field(0), field(8), &records,
                                                    field(16) as usize, field(24) as usize));
    }
}
''')
inputs = b"".join(struct.pack("<24Q", a, b, h, n, *r[0], *r[1]) for a, b, h, n, r in cases)
actual = subprocess.check_output([runner], input=inputs).decode().splitlines()
assert len(actual) == len(cases)
changed = 0
for case, got in zip(cases, actual):
    expected = model(*case, tables)
    assert got == expected, (case, got, expected)
    changed += got != model(*case, corrupt)
print("Rust matches", len(actual), "input SHA256", sha(inputs), flush=True)
print(collections.Counter(v.split("(")[0] if v.startswith("Ok") else v for v in actual), flush=True)
print("mutant second table tag 0/1 swap mismatches", changed, flush=True)
assert changed > 0
