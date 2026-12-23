"""Bounded static CFG model. Only the independently compiled Rust probe runs."""
import hashlib
from pathlib import Path
import subprocess as sp
import sys

import capstone as cs

sys.path.insert(0, "tools")
import hip3_disabled_state_codec_115 as h

data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == h.SHA115
img = h.Image(data)
fde = {f["start"]: f["end"] for f in h.fde_extents.fde_extents(data)[1]}
print("RE-010 #3920 Linux x86-64", h.SHA115, "capstone", cs.__version__)
print(sp.check_output(["rustc", "--version"], text=True).strip())
import struct

work = Path("work/regescape")
work.mkdir(exist_ok=True)
src = Path("src/node115-hip3-disabled-state-codec/src/lib.rs")
print("lib.rs", hashlib.sha256(src.read_bytes()).hexdigest())
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
def code(start):
    raw = img.read(start, fde[start]-start)
    ins = {i.address-start: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in ins.values()) == len(raw)
    print("FDE", hex(start), hex(fde[start]))
    for i in ins.values():
        print(hex(i.address), i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip())
    return ins


def edge(ins, off, dest):
    i = ins[off]
    assert i.operands[0].imm == dest
    print("edge", hex(i.address), hex(dest), i.bytes.hex())


def slot(i, addr):
    assert i.address+i.size+i.disp == addr


for start in (0x1df0260, 0x3f7d8b0):
    ins = next(md.disasm(img.read(start+0x90, 6), start+0x90))
    assert ins.mnemonic == "call"
    slot(ins, 0x64e08f8)
    print("caller", hex(ins.address), ins.bytes.hex(), "slot 0x64e08f8")
assert img.relative_addends([0x64e08f8])[0x64e08f8][1] == 0x5c56b60
reader = code(0x5c56b60)
edge(reader, 0x5f, 0x5c567c0)
edge(reader, 0x4a, 0x5c55f50)
edge(reader, 0x1d0, 0x5c56600)
scan = code(0x5c567c0)
edge(scan, 0x12a, 0x5c569e0)
tail = code(0x5c569e0)
esc = code(0x5c55f50)
for start, off in [(0x5c56600, 21), (0x5c56660, 21), (0x5c566b0, 21)]:
    edge(code(start), off, 0x5c56920)
edge(esc, 0x165, 0x5c56660)
edge(esc, 0x19f, 0x5c566b0)
edge(esc, 0x1b5, 0x5c56110)


def imm(i):
    return i.operands[-1].imm


table = 0x5c55f8d + esc[0x36].disp
size = imm(esc[0x2d])+1
assert (table, size) == (0x946230, 84)
raw = img.read(table, size*4)
print("table", hex(table), raw.hex())
first = (-imm(esc[0x2a])) & 255
mapping = {}
for b, displacement in enumerate(struct.unpack("<84i", raw), first):
    addr = table+displacement
    if addr == 0x5c560e1:
        continue
    if addr == 0x5c560f6:
        unicode_byte = b
        continue
    store = esc[addr-0x5c55f50+22]
    assert store.mnemonic == "mov" and store.operands[0].size == 1
    mapping[b] = imm(store)
    print("emit", hex(b), hex(addr), store.bytes.hex(), hex(mapping[b]))
assert len(mapping) == 8
quote, slash, limit = [imm(scan[k]) for k in (41, 50, 59)]
assert [quote, slash, limit] == [imm(tail[k]) for k in (37, 42, 47)]
eof, control, invalid = imm(reader[0x1a6]), imm(reader[0x1b8]), imm(esc[0x191])
assert eof == imm(esc[0x149])
add, low, q, s, high = [imm(scan[k]) for k in (68, 119, 129, 139, 175)]


def stop(data, i, mask=high):
    if i == len(data) or data[i] in (quote, slash) or data[i] < limit:
        return i
    i += 1
    while i+8 <= len(data):
        word = int.from_bytes(data[i:i+8], "little")
        hits = (~word & mask & ((word+low) | ((word ^ q)+add) | ((word ^ s)+add)))
        if hits:
            return i+((hits & -hits).bit_length()-1)//8
        i += 8
    while i < len(data) and data[i] >= limit and data[i] not in (quote, slash):
        i += 1
    return i


def model(data, mask=high, emit=mapping):
    i = 2
    text = bytearray()
    while True:
        j = stop(data, i, mask)
        text.extend(data[i:j])
        i = j
        if i == len(data):
            status = eof
            break
        token = data[i]
        i += 1
        if token == quote:
            assert data[i:i+1] == b":"
            if text in names:
                return f"{i+1} ok{names.index(text)}"
            status = (b"unknown variant "+b"\x60"+text+b"\x60, expected one of "
                      + b"\x60"+b"\x60, \x60".join(names)+b"\x60").hex()
            break
        if token != slash:
            status = control
            break
        if i == len(data):
            status = eof
            break
        b = data[i]
        i += 1
        if b not in emit:
            status = "unicode" if b == unicode_byte else invalid
            break
        text.append(emit[b])
    return f"{i} {data[:i].count(10)+1} {i-data.rfind(bytes([10]),0,i)-1} {status}"


names = [b"Na", b"UserDisabled", b"ValidatorDisabled", b"m"]
cases = [b'{"'+name+b'":' for name in names]
cases += [b'{"', b'{"abc\\', b'{"abc', b'{"a\\n\\t\\"tail":']
for b in range(128):
    cases.append(b'{"x\\'+bytes([b])+b'y":')
for n in range(18):
    for b in range(128):
        mid = bytes([b])
        if b == quote:
            mid += b":"
        cases.append(b'{"'+b'x'*n+mid+b'abcdefghijk":')
    cases.append(b'{"'+b'x'*n+"é😀".encode()+b'":')
expected = list(map(model, cases))
wire = "".join(b.hex()+"\n" for b in cases)
for opt in ("0", "3"):
    flags = ["rustc", "--edition=2021", "-Copt-level="+opt]
    lib = work / "libcodec.rlib"
    sp.run(flags+["--crate-name=codec", "--crate-type=rlib", src, "-o", lib], check=True)
    sp.run(flags+[Path(__file__).with_name("probe.rs"), "--extern", f"codec={lib}",
                  "-o", work/"probe"], check=True)
    got = sp.check_output([work/"probe"], input=wire, text=True).splitlines()
    assert got == expected, next((cases[i], a, b) for i, (a,b) in enumerate(zip(got,expected)) if a!=b)
    print("opt", opt, "matched", len(got))
for change in [dict(mask=high ^ 128), dict(emit={**mapping, ord("n"):13})]:
    count = sum(model(b, **change) != exp for b, exp in zip(cases, expected))
    assert count
    print("mutated", list(change), "mismatches", count)
