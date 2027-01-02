"""Run from the checkout root. Only the newly built Rust driver is executed."""
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

if not __debug__:
    raise RuntimeError("assertions required")
PACKET = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
GATE, HELPER, PEER, CALLER = 0x4488300, 0x421a520, 0x3c0f840, 0x517b760
sha = lambda data: hashlib.sha256(data).hexdigest()
data = NODE.read_bytes()
assert sha(data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha(data), "capstone", cs.__version__)
elf = ELFFile(NODE.open("rb"))
text = elf.get_section_by_name(".text")
ro = elf.get_section_by_name(".rodata")
pool = ro.data()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ends = {r["start"]: r["end"] for r in eh_frame_records(data)[1]}
slots = {}
for offset, info, addend in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
    if info == 8 and addend in (GATE, HELPER, PEER):
        slots.setdefault(addend, []).append(offset)


def body(start):
    assert text["sh_addr"] <= start < ends[start], hex(start)
    i = text["sh_offset"] + start - text["sh_addr"]
    return data[i:i + ends[start] - start]


def decode(start):
    ins = list(md.disasm(body(start), start))
    assert ins[-1].address + ins[-1].size == ends[start]
    heads = {i.address for i in ins}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in heads
    print(f"FDE {start:#x}..{ends[start]:#x} instructions={len(ins)}")
    return ins


def refs(ins):
    for i in ins:
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                yield i, i.address + i.size + op.mem.disp


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


for i, addr in refs(decode(CALLER)):
    if addr in slots[GATE]:
        assert i.mnemonic == "call"
        show(i)
        print(f"RELATIVE {addr:#x} -> {GATE:#x}")
        break
else:
    raise ValueError("missing caller")

peer = {}
for i, addr in refs(decode(PEER)):
    if i.mnemonic in ("addsd", "movsd", "mulsd"):
        show(i)
        peer.setdefault(i.mnemonic, set()).add(addr)


def record(name, start):
    rows = json.loads(Path(f"research/byte-windows/fp-{name}.json").read_text())["windows"]
    row, = [r for r in rows if r["start"] == start]
    assert row["end"] == ends[start]
    return row


helper = record("l1-shared", HELPER)
assert helper["source"]["body_sha256"] == sha(body(HELPER))
slot, = slots[HELPER]
print(helper["id"], f"RELATIVE {slot:#x} -> {HELPER:#x}")
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())


def compile_objects(tmp):
    layout = Path("research/work-items/RE-007-node115-risk-exchange-vaults-logic-byte-matches/main.rs").read_text()
    start = layout.index("#[repr(u16)]\npub enum L1Err")
    (tmp / "layout.rs").write_text(layout[start:layout.index("\n}", start)+2])
    for name in ("helper.rs", "gate.rs"):
        (tmp / name).write_bytes((PACKET / name).read_bytes())

    def rust(*args):
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-O", "-Ccodegen-units=1",
                        "-Crelocation-model=pie", "-Coverflow-checks=yes", "-L", ".", *args],
                       cwd=tmp, check=True)

    for name, source in (("gates", "order-band-gates"), ("spot", "spot-price-band")):
        rust("--crate-type=rlib", "--crate-name", name,
             Path(f"src/node115-{source}/lib.rs").resolve())
    rust("--crate-type=rlib", "helper.rs", "--extern", "spot=libspot.rlib", "--emit=obj,link")
    rust("gate.rs", "--extern", "helper=libhelper.rlib", "--extern", "spot=libspot.rlib",
         "--extern", "gates=libgates.rlib", "--emit=obj,link")
    print(subprocess.check_output([tmp / "gate"], text=True).strip())


def predict(obj, name, base, external=None):
    elfobj = ELFFile(obj.open("rb"))
    syms = elfobj.get_section_by_name(".symtab")
    func, = [s for s in syms.iter_symbols() if name in s.name and s["st_size"]]
    sec = elfobj.get_section(func["st_shndx"])
    raw = sec.data()
    assert len(raw) == func["st_size"] == ends[base] - base
    print(name, "unlinked", raw.hex())
    fields = {}
    for rel in elfobj.get_section_by_name(".rela" + sec.name).iter_relocations():
        sym = syms.get_symbol(rel["r_info_sym"])
        k, kind = rel["r_offset"], rel["r_info_type"]
        assert rel["r_addend"] == -4 and raw[k:k+4] == bytes(4)
        if kind == 9:
            assert sym.name == external and sym["st_shndx"] == "SHN_UNDEF"
            dest, rule = slot, "GOTPCREL"
        else:
            assert kind == 2
            constants = elfobj.get_section(sym["st_shndx"])
            n = constants["sh_entsize"]
            pos = sym["st_value"]
            value = constants.data()[pos:pos+n]
            assert len(value) == n and n in (8,16)
            rule = "PC32"
            if n == 16:
                hits = []
                at = pool.find(value)
                while at >= 0:
                    if (ro["sh_addr"] + at) % 16 == 0:
                        hits.append(ro["sh_addr"] + at)
                    at = pool.find(value, at+1)
                dest, = hits
            else:
                op = {-1.0:"addsd", 1.0:"movsd", 100.0:"mulsd"}[struct.unpack("<d",value)[0]]
                dest, = peer[op]
                idx = dest - ro["sh_addr"]
                assert pool[idx:idx+n] == value
                rule += "/" + op
        fields[k] = struct.pack("<i", dest + rel["r_addend"] - (base+k))
        print(f"+{k:03x} {rule} {sym.name} -4 -> {dest:#x} {fields[k].hex()}")
    return func.name, raw, fields


def differences(raw, fields, observed):
    expected = {k+j:b for k, word in fields.items() for j,b in enumerate(word)}
    assert len(expected) == 4*len(fields)
    return [i for i,(a,b) in enumerate(zip(raw, observed, strict=True)) if expected.get(i,a) != b]


with tempfile.TemporaryDirectory(dir=Path("work").resolve()) as folder:
    tmp = Path(folder)
    compile_objects(tmp)
    symbol, h, hf = predict(tmp/"helper.o", "6exempt", HELPER)
    _, g, gf = predict(tmp/"gate.o", "5check", GATE, symbol)

assert (len(hf),len(gf)) == (16,8)
row = record("risk", GATE)
assert row["source"]["body_sha256"] == sha(g)
print(row["id"], sha(g))
for base, raw, fields in [(HELPER,h,hf), (GATE,g,gf)]:
    target = body(base)
    dis = decode(base)
    assert {i.address-base+i.disp_offset for i,_ in refs(dis)} == fields.keys()
    for i in dis:
        if base == GATE and (i.group(cs.CS_GRP_JUMP) or i.mnemonic in ("call","mov","movsd","divsd","mulsd","ucomisd","test")):
            show(i)
    delta = differences(raw, fields, target)
    print(f"{base:#x} size={len(raw)} raw_diff={sum(a!=b for a,b in zip(raw,target))} predicted_diff={delta}")
    assert not delta
    for k in fields:
        corrupt = fields.copy()
        corrupt[k] = bytes([fields[k][0] ^ 1]) + fields[k][1:]
        assert differences(raw, corrupt, target) == [k]
    print(len(fields), "single field corruptions rejected")
assert sha(body(GATE)) == row["target_body_sha256"]

# Corrupt only the placement input. A value-only check would accept this.
correct, = peer["mulsd"]
scale = struct.pack("<d", 100.0)
other = ro["sh_addr"] + pool.index(scale)
assert other != correct
field, = [k for k, word in gf.items()
          if GATE + k + 4 + int.from_bytes(word, "little", signed=True) == correct]
wrong = gf.copy()
wrong[field] = struct.pack("<i", other - GATE - field - 4)
bad = differences(g, wrong, body(GATE))
assert bad and all(field <= k < field+4 for k in bad)
print(f"duplicate 100.0 at {other:#x} rejected at byte offsets {bad}")
