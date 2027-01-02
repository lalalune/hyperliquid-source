"""Static ELF observations and offline Rust comparison. Run from repo root."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, unpack_from
from subprocess import check_output
import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")
packet = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #3907 #115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
with node.open("rb") as file:
    elf = ELFFile(file)
    segments = list(elf.iter_segments(type="PT_LOAD"))
    rela = elf.get_section_by_name(".rela.dyn").data()
    eh = elf.get_section_by_name(".eh_frame")["sh_addr"]


def read(va, size):
    (offset,) = [s["p_offset"] + va - s["p_vaddr"] for s in segments
                 if 0 <= va - s["p_vaddr"] <= s["p_filesz"] - size]
    return data[offset:offset + size]


refs = {}
for addr, kind, target in iter_unpack("<QQq", rela):
    if kind == 8:
        refs[addr] = target

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
# FDE VAs located through work/index. Check CIE links and PC-relative ranges in ELF.
for record, start, end in [
    (0xfc60bc, 0x5aac7c0, 0x5aacc22), (0xf9c404, 0x5821150, 0x5821243),
    (0xf9c43c, 0x5821250, 0x5821335), (0xf9c6ac, 0x5822490, 0x58225b5),
    (0xf9c6ec, 0x58225c0, 0x58226fc), (0xf9c728, 0x5822700, 0x582270e),
    (0xcbd018, 0x16087a0, 0x16090ed), (0xcbd088, 0x1609100, 0x1609301),
    (0xcbd1dc, 0x1609930, 0x160995f), (0xcbd1f0, 0x1609a40, 0x1609a6c),
]:
    length, cie, delta, size = unpack_from("<IIiI", read(record, 16))
    assert length >= 12 and record + 4 - cie == eh
    assert record + 8 + delta == start and start + size == end
    body = list(md.disasm(read(start, size), start))
    assert sum(i.size for i in body) == size
    boundaries = {i.address for i in body}
    for i in body:
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in boundaries
        ins[i.address] = i
    print(f"FDE {record:x} {start:x}..{end:x} {len(body)} instructions")


def show(pc):
    i = ins[pc]
    print(f"{pc:x} {i.mnemonic} {i.op_str}")
    return i


def rip(pc):
    i = show(pc)
    assert any(op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP for op in i.operands)
    return pc + i.size + i.disp


def dest(table, slot):
    if isinstance(slot, bool) or slot < 0:
        raise ValueError("dest slot must be non-negative: %r" % (slot,))
    target = table + unpack_from("<i", read(table + 4 * slot, 4))[0]
    assert target in ins
    print(f"{table:x}[{slot}] -> {target:x}")
    return target


def literal(pc, size):
    return read(rip(pc), size).decode("ascii")


for pc, target in [(0x5aac7ec, 0x5aac93b), (0x5aac95e, 0x5aac9ec),
                   (0x5aac9f2, 0x5821150), (0x5aaca0d, 0x5aacb32),
                   (0x5aacb97, 0x5821250), (0x5aacbb1, 0x5821250),
                   (0x5aacb4e, 0x5aacbed), (0x1609115, 0x1609192)]:
    assert show(pc).operands[0].imm == target
assert dest(rip(0x5aaca19), 6) == 0x5aacb91
for pc in (0x5aac958, 0x5aaca09, 0x5aacb3e, 0x5aacbed, 0x5aacbfe,
           0x5aacc02, 0x5aacc07, 0x5aacc0b, 0x1608c29, 0x1608c2e,
           0x1608c33, 0x1609111, 0x1609192, 0x1609196, 0x582127d,
           0x5821281, 0x5822703, 0x5822706, 0x582270a):
    show(pc)
assert refs[rip(0x58212fa)] == 0x58225c0
assert refs[rip(0x58226d9)] == refs[rip(0x5821312)] == 0x5822700
assert dest(rip(0x58212a6), 3) == 0x5821305
assert dest(rip(0x5822616), 3) == 0x58226cc
slow, fast = [show(pc).operands[1].imm for pc in (0x58226cf, 0x5821308)]
assert (slow, fast) == (3, 2)
table = rip(0x16087b8)
assert [dest(table, k) for k in (0, 2, 3, 5)] == [0x16087c8, 0x1608a2a, 0x1608aba, 0x1608c29]
for pc, target in [(0x1608af3, 0x1609a40), (0x1608b1b, 0x1609930), (0x1608c8f, 0x1609100)]:
    slot = rip(pc) + 24
    assert refs[slot] == target
    print(f"RELA {slot:x} -> {target:x}")

lengths, pointers = rip(0x1609939), rip(0x1609944)
assert (lengths, pointers) == (rip(0x1609a46), rip(0x1609a51))
names = {}
for tag in (2, 3, 4, 12):
    n, = unpack_from("<Q", read(lengths + tag * 8, 8))
    names[tag] = read(refs[pointers + tag * 8], n).decode("ascii")
print("integer names", names)
n, = unpack_from("<Q", read(rip(0x5aacb3e) + 8, 8))
typename = literal(0x5aacb32, n)
descriptor = read(rip(0x5aacb47), 16)


def bounds(raw):
    kind, low, high = unpack_from("<QII", raw)
    if kind or low or high != ins[0x5aaca09].operands[1].imm:
        raise ValueError("range disagrees with unsigned dispatch")
    return low, high


lo, hi = bounds(descriptor)
try:
    bounds(descriptor[:12] + bytes([hi ^ 1]) + descriptor[13:])
except ValueError as e:
    print("corrupt descriptor rejected:", e)
else:
    raise AssertionError("corrupt maximum accepted")

# Field order follows formatter calls. Use Rust compact Debug punctuation.
end = literal(0x16087d8, 13)
additional = literal(0x16087f5, 10)
limit = literal(0x1608a35, 13)
invalid = literal(0x1608acf, 18)
expected = literal(0x1608aec, 8)
found = literal(0x1608b14, 5)
assert found == literal(0x1608ca4, 5)
variant = literal(0x1608c43, 17)
type_key = literal(0x1608c60, 9)
allowed = literal(0x1608c88, 7)
range_name = literal(0x16091a6, 5)
minimum, maximum = literal(0x16091c3, 3), literal(0x16091eb, 3)
interval = f"{range_name} {{ {minimum}: {lo}, {maximum}: {hi} }}"
rows = []


def case(payload, message, consumed, charged, budget=20):
    line = " ".join(map(str, [budget, *payload]))
    rows.append((line, f"{message} | {consumed} {charged}"))


def bad_integer(want, got):
    return f"{invalid} {{ {expected}: {names[want]}, {found}: {names[got]} }}"


case([hi, 42, 17], f"ok {hi}", 3, 20)
for wire, index in [([7], 7), ([251, 7, 0], 7), ([252] + [255]*4, 2**32 - 1)]:
    case(wire + [42], f'{variant} {{ {type_key}: "{typename}", {allowed}: {interval}, {found}: {index} }}',
         len(wire), 4)
case([7], limit, 0, 4, 3)
case([6, 42, 17], limit, 2, 20, 19)
case([252, 1, 2], f"{end} {{ {additional}: 2 }}", 1, 4)
case([6, 42, 253, 1], f"{end} {{ {additional}: 7 }}", 3, 20)
for marker, got in [(253, 3), (254, 4), (255, 12)]:
    for count in (4, 5):
        case([marker] + [0]*(count-1), bad_integer(2, got), int(count == 4), 4)
for index in (1, 5, 6):
    for prefix in ([index], [index, 42]):
        for marker, got in [(254, 4), (255, 12)]:
            for count, want in [(8, slow), (9, fast)]:
                case(prefix + [marker] + [0]*(count-1), bad_integer(want, got),
                     len(prefix) + int(count == 8), 4 + 8*len(prefix))

print(check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
cmd = ["cargo", "+1.95.0", "run", "--quiet", "--offline", "--locked", "-j2",
       "--target-dir", "work/02build", "--manifest-path", "src/node115-client-blocks-error/Cargo.toml",
       "--example", "client-blocks-diagnostics"]
for profile in ([], ["--release"]):
    print(" ".join(cmd + profile))
    lines = check_output(cmd + profile, input="".join(k+"\n" for k, _ in rows), text=True).splitlines()
    for (key, answer), actual in zip(rows, lines, strict=True):
        assert answer == actual, (key, answer, actual)
        if profile:
            print(key, "=>", actual)
    print(len(lines), "matched")
