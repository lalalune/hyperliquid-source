# SPDX-License-Identifier: MIT
"""Static node 115 Oracle field evidence. No target execution."""
from hashlib import sha256
from pathlib import Path
from itertools import permutations
from struct import unpack_from, iter_unpack
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
baseline = sys.argv[1:] == ["baseline"]
assert baseline or not sys.argv[1:]
path = Path("artifacts/node/115/hl-node")
b = path.read_bytes()
digest = sha256(b).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
with path.open("rb") as stream:
    elf = ELFFile(stream)
    hdr, frame, text, rel = [elf.get_section_by_name(n) for n in
                             (".eh_frame_hdr", ".eh_frame", ".text", ".rela.dyn")]
    h, data = hdr["sh_addr"], hdr.data()
    assert data[:4] == bytes.fromhex("011b033b")
    fdes = {h+s: h+o for s, o in iter_unpack("<ii", data[12:])}
    rela = {a: t for a, kind, t in iter_unpack("<QQq", rel.data()) if kind == 8}
    assert frame["sh_addr"] == frame["sh_offset"]
    delta = text["sh_addr"] - text["sh_offset"]
    assert delta == 4096 and elf.get_section_by_name(".rodata")["sh_offset"] == 0x430400

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ins = {}
def body(start):
    if start in ins:
        return
    f = fdes[start]
    p, size = unpack_from("<iI", b, f+8)
    assert f+8+p == start and 0 < size < 14000
    raw = b[start-delta:start-delta+size]
    decoded = list(md.disasm(raw, start))
    assert decoded[-1].address + decoded[-1].size == start+size
    ins.update((i.address, i) for i in decoded)
    print(f"FDE {f:x} {start:x}..{start+size:x} {size} {sha256(raw).hexdigest()}")

def at(a, want=None):
    i = ins[a]
    s = i.mnemonic + " " + i.op_str
    print(f"{a:x} {i.bytes.hex()} {s}".rstrip())
    if want:
        assert s == want, (hex(a), s, want)
    return i

def edge(a, t, op="call"):
    at(a, f"{op} {t:#x}")
    if op in ("call", "jmp") and t not in ins:
        body(t)

def rip(a):
    i = at(a)
    assert i.mnemonic == "lea" and i.operands[1].mem.base == X86_REG_RIP
    return a+i.size+i.disp

def literal(a, name):
    t = rip(a)
    assert b[t:t+len(name)] == name.encode()
    print(f"{t:x}", name)

def span(a, end):
    while a < end:
        a += at(a).size
    assert a == end

# Byte cursor and the post-increment overflow path are local to this copy.
body(0x4a88230)
span(0x4a896e7, 0x4a8970e)
edge(0x4a8970e, 0x481aee0)
assert fdes[0x481aee0] == 0x12ccc84 and 0x481ba27-0x481aee0 == unpack_from("<I", b, 0x12ccc90)[0]
span(0x481aeea, 0x481af06)
desc = rip(0x481af06)
assert rela[desc] == 0x9106f0 and unpack_from("<Q", b, desc-8192+8)[0] == 29
assert b[rela[desc]:rela[desc]+29] == b"struct Oracle with 9 elements"
print(hex(desc), hex(rela[desc]), "struct Oracle with 9 elements")
span(0x481af3a, 0x481af63)
edge(0x481af63, 0x58933c0)
span(0x481af68, 0x481af75)
span(0x5893418, 0x5893432)

# Each row lists the byte path, duplicate-key branch, named read and
# visit_bytes path. The two middle price positions alias.
rows = [
    ("lmpe", 0x481b451, 0x5891c80, 0x4a8860f, 0x4a8adb9, 0x4a8861e, 0x4c05040, 0x4c05703, 0x586eef0),
    ("psro", 0x481b50a, 0x589b7c0, 0x4a88a43, 0x4a8af75, 0x4a88a52, 0x49b2670, 0x49b2d33, 0x587cd50),
    ("pmpo", 0x481b5e3, 0x5896a70, 0x4a88aed, 0x4a8ae97, 0x4a88afc, 0x48b2f20, 0x48b35e3, 0x586f820),
    ("pmep", 0x481b684, 0x5896a70, 0x4a8892c, 0x4a8af2b, 0x4a8893b, 0x48b2f20, 0x48b35e3, 0x586f820),
    ("mpcg", 0x481b719, 0x589e420, 0x4a88b88, 0x4a8b006, 0x4a88b97, 0x4a9e410, 0x4a9ead3, 0x58751a0),
]
body(0x5941c70)
literal(0x5941c7b, "a map or a sequence of tuples")
at(0x5941c82, "mov edx, 0x1d")
def table(site, dest, operand):
    edge(site, dest)
    t = rip(dest+operand)
    assert rela[t+24] == 0x5941c70
    print(f"table {t:x} +24 -> {rela[t+24]:x}")
    return t

byte, named = [], []
for name, site, visitor, branch, duplicate, read, inner, reject, other in rows:
    if visitor == 0x5896a70:
        edge(site, 0x4e16930)
        site = 0x4e16986
    elif visitor == 0x589e420:
        edge(site, 0x4e17290)
        site = 0x4e172e6
    byte.append(table(site, visitor, 0x24))
    edge(branch, duplicate, "jne")
    literal(duplicate, name)
    edge(read, inner)
    named.append(table(reject, other, 0x25))

def matches(a, c):
    return [[rows[j][0] for j,y in enumerate(c) if x == y] for x in a]

def assignments(left, right):
    return [order for order in permutations(range(5)) if [right[j] for j in order] == left]

if baseline:
    assert len(assignments([rela[x+24] for x in byte], [rela[x+24] for x in named])) == 120
    print("formatter permutations 120/120")
    links = matches([rela[x+24] for x in byte], [rela[x+24] for x in named])
    assert all(len(x) == 5 for x in links)
    print("formatter only", links, "25 candidate pairs, 0 unique positions")
    sys.exit()

def check(a, c):
    assert matches(a, c) == [["lmpe"], ["psro"], ["pmpo","pmep"], ["pmpo","pmep"], ["mpcg"]]
check(byte, named)
print("table identity", matches(byte, named), "7 candidate pairs, 3 unique positions")
orders = assignments(byte, named)
assert orders == [(0,1,2,3,4), (0,1,3,2,4)]
print("table permutations 2/120", orders)
at(0x481af85)
at(0x481b0e4)
span(0x481b445, 0x481b714)
span(0x481b714, 0x481b73d)
span(0x4e17290, 0x4e172eb)
span(0x589e47c, 0x589e494)
span(0x481b7f0, 0x481b82f)
span(0x481b8fc, 0x481b947)
at(0x481b8fc, "mov qword ptr [r14 + 0x170], rbp")
# Map and tuple routes, including the enclosing guard.
edge(0x4a889b8, 0x4a8ae4d, "je")
literal(0x4a8ae4d, "err_dur_guard")
edge(0x4a889c3, 0x49eff30)
edge(0x4a8aa42, 0x4a9e410)
edge(0x4a9e545, 0x597a950)
edge(0x4a9e5f3, 0x59cd530)
edge(0x59cd607, 0x49d6db0)
for k,v in [(0x597aaad,0x597ab1f), (0x49d6f51,0x49d6fc3)]:
    edge(k, 0x478ba90)
    edge(v, 0x49eff30)
for site in (0x597ac3c, 0x59cd6e6):
    edge(site, 0x4dac4b0)

# Borrowed writer and its direct (non-buffered tuple) arm.
body(0x5180a30)
at(0x5180a40, "mov r14, rsi")
literal(0x5180af0, "err_dur_guard")
at(0x5180b0e, "lea rsi, [r14 + 0x190]")
edge(0x5180b1d, 0x4d9ca80)
for a, offset in [(0x5180c7a,240), (0x5180c99,272), (0x5180cb8,304), (0x5180cde,336)]:
    assert at(a).disp == offset
literal(0x5180c5c, "lmpe")
edge(0x5180ca8, 0x520cb30)
literal(0x520cb4e, "psro")
edge(0x5180cce, 0x520bd40)
edge(0x5180cf4, 0x520bd40)
literal(0x5180cbf, "pmpo")
literal(0x5180ce5, "pmep")
span(0x481b86f, 0x481b8e9)
span(0x5180d04, 0x5180d16)
at(0x5180d04, "add r14, 0x170")
edge(0x5180d16, 0x520d3d0)
literal(0x520d3ee, "mpcg")
span(0x520d3f5, 0x520d40b)
edge(0x520d4e9, 0x5299f70)
span(0x529a132, 0x529a159)
span(0x529a18c, 0x529a1ae)
span(0x529a22e, 0x529a27a)
at(0x529a272, "mov rdx, r13")
edge(0x529a275, 0x5320fa0)
span(0x5320fb7, 0x5320fc5)
span(0x532106e, 0x5321082)
edge(0x5321082, 0x50bc550, "jmp")
span(0x50bc560, 0x50bc5e9)
span(0x50bc5f2, 0x50bc61a)
edge(0x50bc615, 0x5304700)
span(0x530475c, 0x530477a)
span(0x5304793, 0x53047a7)
span(0x529a337, 0x529a345)
at(0x529a33a, "mov rsi, rbx")
edge(0x529a340, 0x4d9ca80)
for a, name in [(0x50bc57a,"ReferenceOracleKey"), (0x50bc581,"p"),
                (0x50bc5f9,"s"), (0x50bc640,"Spot"), (0x50bc5e9,"Mark"),
                (0x50bc663,"ExternalPerp"), (0x5304766,"nativePx"),
                (0x5304793,"usdtUsdcPx"), (0x4d9caf7,"err_duration"),
                (0x4d9cb2b,"first_err_time"), (0x4d9cbd8,"last_err_time")]:
    literal(a, name)
    if a in (0x4d9caf7,0x4d9cb2b,0x4d9cbd8):
        at(a+7, f"mov edx, {len(name):#x}")
        edge(a+15, 0x57cf860)

def split():
    assert at(0x529a144, "lea rax, [r13 + 0x30]").disp == 48
    assert ins[0x529a148].op_str == "qword ptr [rsp + 0xd8], rax"
    assert at(0x529a150, "lea rbx, [r13 + 0x10]").disp == 16

def key():
    literal(0x50bc57a, "ReferenceOracleKey")

def link():
    check(byte[:-1]+[rip(0x589e444)], named)

split()
# Change one decoded instruction at a time, after authenticating the ELF.
for a, test, label in [(0x529a144,split,"stride"), (0x529a150,split,"value offset"),
                       (0x50bc57a,key,"key name"), (0x589e444,link,"visitor table")]:
    saved = ins[a]
    raw = bytearray(saved.bytes)
    raw[saved.disp_offset] ^= 1
    ins[a] = next(md.disasm(bytes(raw), a))
    try:
        test()
    except AssertionError:
        print("rejected", label)
    else:
        raise AssertionError(label)
    finally:
        ins[a] = saved
    test()
try:
    check(byte, named[:3]+[named[4], named[3]])
except AssertionError:
    print("rejected pmep/mpcg swap")
else:
    raise AssertionError("swap")
check(byte, named[:2]+[named[3],named[2],named[4]])
print("pmpo/pmep swap indistinguishable by table, as expected")
