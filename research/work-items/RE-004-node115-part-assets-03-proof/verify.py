"""Static #115 placement proof. No linked text is written or run."""
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

START = 0x4483920
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
os.chdir(ROOT)
if not __debug__:
    raise SystemExit("assertions required")
image = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(image).hexdigest() == SHA
print("node115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(BytesIO(image))
frames = {r["start"]: r for r in eh_frame_records(image)[1]}
wanted = {START, 0x4483860, 0x44831a0, 0x2a82220, 0x421a520, 0x4524e40,
          0x1680cbf, 0x47171f0, 0x47172c0, 0x3ed2d10}
rows = {r["start"]: r for r in json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())
        ["windows"] if r["target"] == "node115" and r["start"] in wanted}
assert rows.keys() == wanted
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


loads = [(s["p_vaddr"], s["p_filesz"], s["p_offset"]) for s in elf.iter_segments(type="PT_LOAD")]


def read(va, n):
    if n < 0:
        raise ValueError("negative read size")
    off, = (o + va - a for a, size, o in loads if a <= va and va+n <= a+size)
    return image[off:off+n]


def body(va):
    f = frames[va]
    r = rows[va]
    assert f["end"] == r["end"]
    b = read(va, f["end"] - va)
    assert sha256(b).hexdigest() == r["target_body_sha256"]
    print("FDE", hex(f["fde"]), hex(va), hex(f["end"]), r["id"])
    return b


def decode(va):
    b = body(va)
    ins = {i.address: i for i in md.disasm(b, va)}
    assert sum(i.size for i in ins.values()) == len(b)
    return ins


def rip(i):
    m, = [o.mem for o in i.operands if o.type == cs.CS_OP_MEM]
    assert m.base == cs.x86.X86_REG_RIP
    return i.address + i.size + m.disp


def show(i):
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)


dyn = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
       if t == 8}
got = elf.get_section_by_name(".got")
peers = {a: decode(a) for a in (0x4483860, 0x44831a0, 0x2a82220)}
symbols = {}
# Separate user predicate, arithmetic and bounds call sites.
for name, dest, caller, site in [
        ("8reserved17", 0x421a520, 0x2a82220, 0x2a82308),
        ("14quantity_alert17", 0x4524e40, 0x44831a0, 0x44833ee),
        ("18panic_bounds_check", 0x1680cbf, 0x4483860, 0x4483917)]:
    body(dest)
    slot, = [a for a, v in dyn.items() if v == dest and
             0 <= a - got["sh_addr"] < got["sh_size"]]
    i = peers[caller][site]
    assert i.mnemonic == "call" and rip(i) == slot
    show(i)
    symbols[name] = (9, slot)

calls = [i for i in peers[0x4483860].values()
         if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM]
for name, i in zip(("3get17", "4hash17", "12get_index_of17"), calls, strict=True):
    show(i)
    dest = i.operands[0].imm
    body(dest)
    symbols[name] = (4, dest)


def build():
    crate = ROOT / "src/node115-risk-side-margin-swap"
    vendor = ROOT / "src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0"
    flags = f"--remap-path-prefix={vendor}=/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap"
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--locked", "--offline",
                        "-j2", "-q", "-p", "side_margin_l1", "--", "--emit=obj"],
                       cwd=crate, env=dict(os.environ, CARGO_TARGET_DIR=tmp, RUSTFLAGS=flags), check=True)
        obj, = (Path(tmp) / "release/deps").glob("side_margin_l1-*.o")
        return obj.read_bytes()


def rels(obj, sec):
    return obj.get_section_by_name(".rela" + sec.name)


def ref(obj, table, rel):
    sym = obj.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"])
    if sym["st_shndx"] == "SHN_UNDEF":
        return sym.name, None
    assert sym["st_value"] == 0
    s = obj.get_section(sym["st_shndx"])
    return s.name, s


def locate(obj, sec, verbose):
    data = sec.data()
    table = rels(obj, sec)
    rel, = table.iter_relocations()
    assert rel["r_info_type"] == 1 and rel["r_offset"] == 0
    name, string = ref(obj, table, rel)
    start = rel["r_addend"]
    zero, length, line, col = struct.unpack("<QQII", data)
    path = string.data()[start:start+length]
    assert zero == 0 and length == len(path)
    ro = elf.get_section_by_name(".data.rel.ro")
    matches = [a for a, ptr in dyn.items() if 0 <= a - ro["sh_addr"] <= ro["sh_size"] - 24
               and read(a+8, 16) == data[8:] and read(ptr, length) == path]
    # Multiple CGUs may emit identical locations. Require a peer LEA too.
    refs = [i for code in peers.values() for i in code.values()
            if i.mnemonic == "lea" and any(o.type == cs.CS_OP_MEM and
            o.mem.base == cs.x86.X86_REG_RIP for o in i.operands) and rip(i) in matches]
    if verbose:
        print("data candidates", *map(hex, matches))
        for i in refs:
            show(i)
    matches = sorted({rip(i) for i in refs})
    if len(matches) != 1:
        raise ValueError(f"location candidates={len(matches)}")
    if verbose:
        print("location", data.hex(), "R_X86_64_64", start, name, path.hex(), line, col, hex(matches[0]))
    return matches[0]


def predict(blob, verbose=True):
    obj = ELFFile(BytesIO(blob))
    sec, = [s for s in obj.iter_sections() if s.name.startswith(".text.") and "swapped_margin" in s.name]
    raw = sec.data()
    assert len(raw) == 650
    table = rels(obj, sec)
    fields = {}
    for r in table.iter_relocations():
        name, dep = ref(obj, table, r)
        off, kind, addend = (r[k] for k in ("r_offset", "r_info_type", "r_addend"))
        if name.startswith(".data.rel.ro."):
            expected, addr = 2, locate(obj, dep, verbose)
        else:
            (expected, addr), = [v for k, v in symbols.items() if k in name]
        if verbose and kind == 4:
            print("helper section size", dep["sh_size"], "target FDE size", frames[addr]["end"] - addr)
        assert expected == kind and raw[off:off+4] == bytes(4)
        val = struct.pack("<i", addr + addend - (START + off))
        fields[off] = val
        if verbose:
            print(hex(off), {2:"PC32", 4:"PLT32", 9:"GOTPCREL"}[kind], addend, name, hex(addr), val.hex())
    assert len(fields) == 12
    return raw, fields, table["sh_offset"]


blob = build()
raw, fields, rela = predict(blob)
print("ET_REL .text swapped_margin", raw.hex())
ins = decode(START)
assert frames[START]["end"] == START + len(raw)
target = read(START, len(raw))
diff = [k for k, (x, y) in enumerate(zip(raw, target)) if x != y]
# The compact catalogue omits this vector. Keep the complete list from d032b0fd2b33.
assert rows[START]["id"] == "node115-risk-side-margin-swap-4483920"
assert sha256(raw).hexdigest() == (
    "6b575cc64ef675e3b1d76b7c0d073af2bd04e9d5ee2b304ceb0e2ac087bc399c")
assert diff == [
    35, 36, 37, 38, 54, 55, 56, 121, 122, 123, 137, 138, 139, 140, 375, 376, 378, 386, 387,
    388, 389, 552, 553, 555, 560, 561, 562, 563, 584, 585, 587, 597, 598, 599, 600, 631,
    632, 634, 646, 647, 648, 649]
assert len(diff) == rows[START]["bytes"] - rows[START]["raw_equal_bytes"] == 42
if "raw_difference_offsets" in rows[START]:
    assert diff == rows[START]["raw_difference_offsets"]
print("raw differences", diff)
covered = set()
for off, val in fields.items():
    i, = [i for i in ins.values() if i.address+i.size == START+off+4]
    assert i.mnemonic in ("call", "lea")
    show(i)
    assert target[off:off+4] == val
    covered.update(range(off, off+4))
assert len(covered) == 48 and set(diff) <= covered
# Traverse both conditional successors, assuming normal call continuation.
todo, seen = [START], set()
while todo:
    pc = todo.pop()
    if pc in seen:
        continue
    seen.add(pc)
    i = ins[pc]
    if i.group(cs.CS_GRP_JUMP):
        assert i.operands[0].type == cs.CS_OP_IMM
        todo.append(i.operands[0].imm)
    if i.mnemonic not in ("jmp", "ret", "ud2") and pc+i.size < START+650:
        todo.append(pc+i.size)
assert seen == ins.keys()
for pc in (0x4483ad5, 0x4483ad7, 0x4483ada, 0x4483b6c, 0x4483b88, 0x4483b8f):
    show(ins[pc])
assert ins[0x4483ada].operands[0].imm == 0x4483b65
assert ins[0x4483b88].operands[1].imm == -1
assert ins[0x4483b8f].operands[0].imm == 0x4483ae3
print("CFG", len(seen), "raw 608/650 invariant 602/602 predicted 48/48 total 650/650")
bad = bytearray(blob)
bad[rela+16] ^= 1  # first Elf64_Rela.r_addend, leaving text intact
other, wrong, _ = predict(bad, False)
assert other == raw and [k for k in fields if wrong[k] != target[k:k+4]] == [35]
print("corrupt ELF addend rejected +0x23", wrong[35].hex())
bad = bytearray(blob)
pos = blob.index(b"l1/src/qtys/impl_sz.rs")
bad[pos+17] ^= 1
try:
    predict(bad, False)
except ValueError as exc:
    assert str(exc) == "location candidates=0"
    print("corrupt impl_sz path rejected", exc)
else:
    raise AssertionError("bad location accepted")
