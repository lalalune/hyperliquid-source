"""RE-010 #3920. Compare three linked callers, without executing any."""
import io
import struct
import sys
from hashlib import sha256
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

if not __debug__:
    raise RuntimeError("requires assertions")
data = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest)
elf = ELFFile(io.BytesIO(data))
fdes = {r["start"]: r["end"] for r in eh_frame_records(data)[1]}
dyn = {a: (t, b) for a, t, b in struct.iter_unpack(
    "<QQq", elf.get_section_by_name(".rela.dyn").data())}
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
bases = (0x2c4d2f0, 0x55b8420, 0x55b93f0)
tables = (0x60ae3c, 0x927930, 0x927960)
layout = {0x21: 0x3da, 0x6e: 0, 0xf2: 16, 0x10f: 8, 0x9f7: 0}
targets = {
    0x609: (16, (0x619, 0xac8, 0x97c, 0xa7b)),
    0x719: (0, (0x729, 0xcac, 0xe5b, 0xc8e)),
    0xc71: (32, (0xc81, 0xcac, 0xe53, 0xc8e)),
}


def read(section, va, n):
    s = elf.get_section_by_name(section)
    pos = va - s["sh_addr"]
    assert 0 <= pos <= s["sh_size"] - n
    off = s["sh_offset"] + pos
    return data[off:off+n]


def field(ins):
    if ins.mnemonic == "call" and ins.operands[0].type == X86_OP_IMM:
        return ins.imm_offset, ins.operands[0].imm
    for arg in ins.operands:
        if arg.type == X86_OP_MEM and arg.mem.base == X86_REG_RIP:
            return ins.disp_offset, ins.address + ins.size + ins.disp
    return None


def table_check(code, base, k, address, raw):
    offset, expected = targets[k]
    assert field(code[k]) == (3, address)
    assert code[k].mnemonic == "lea" and len(raw) == 16
    reg, out = ("rdx", "rsi") if offset == 32 else ("rax", "rcx")
    assert code[k].op_str.startswith(reg + ", ")
    assert [(code[j].mnemonic, code[j].op_str) for j in (k+7, k+11, k+14)] == [
        ("movsxd", f"{out}, dword ptr [{reg} + r13*4]"),
        ("add", f"{out}, {reg}"), ("jmp", out)]
    result = tuple(address + x - base for x in struct.unpack("<4i", raw))
    assert result == expected and all(j in code for j in result)
    return result


def inspect(index, body, log):
    base = bases[index]
    assert fdes[base] == base + len(body) == base + 4040
    code = {i.address-base: i for i in md.disasm(body, base)}
    assert len(code) == 766 and sum(i.size for i in code.values()) == len(body)
    normalized = bytearray(body)
    fields = {}
    for k, i in code.items():
        ref = field(i)
        if ref:
            pos, dest = ref
            assert pos and pos+4 == i.size
            kind = "rip"
            if i.mnemonic == "call":
                if i.operands[0].type == X86_OP_IMM:
                    kind = "direct"
                else:
                    typ, fn = dyn[dest]
                    assert typ == 8 and fn in fdes
                    kind = f"slot->{fn:#x}"
            if k in targets:
                kind = "table"
            fields[k] = kind, dest
        elif k in layout:
            pos = i.imm_offset if k == 0x6e else i.disp_offset
            dest = (0x1330 if index == 2 else 0x7c0) + layout[k]
            assert pos and struct.unpack_from("<I", i.bytes, pos)[0] == dest
            fields[k] = "layout", dest
        else:
            continue
        normalized[k+pos:k+pos+4] = bytes(4)
        if log:
            print(f"{i.address:#x} +{k:#x} {i.bytes.hex()} field=+{pos} {fields[k][0]} {dest:#x}")
    assert {k for k, (t, _) in fields.items() if t == "layout"} == set(layout)
    for k, (off, _) in targets.items():
        addr = tables[index] + off
        raw = read(".rodata", addr, 16)
        result = table_check(code, base, k, addr, raw)
        if log:
            print(f"{addr:#x}", raw.hex(), *(hex(base+x) for x in result))
            for j in (k, k+7, k+11, k+14):
                i = code[j]
                print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
            for damaged in (raw[:-1], bytes([raw[0]^1])+raw[1:], raw[4:8]+raw[:4]+raw[8:]):
                try:
                    table_check(code, base, k, addr, damaged)
                except AssertionError:
                    continue
                raise ValueError("table corruption accepted")
    return bytes(normalized), fields


bodies = [read(".text", a, 4040) for a in bases]
for base, body in zip(bases, bodies):
    print(hex(base), sha256(body).hexdigest())
rows = [inspect(j, b, True) for j, b in enumerate(bodies)]
for j in (1, 2):
    left, right = bodies[0], bodies[j]
    diff = [k for k in range(len(left)) if left[k] != right[k]]
    print("raw", hex(bases[j]), len(left)-len(diff), "/", len(left), "diff offsets", *map(hex, diff))
    assert rows[0][0] == rows[j][0]
    assert rows[0][1].keys() == rows[j][1].keys()
for k, (kind, addr) in rows[0][1].items():
    values = [r[1][k] for r in rows]
    if len(set(values)) > 1:
        assert kind in ("layout", "table", "direct")
        if kind == "direct":
            assert all(v in fdes for _, v in values)
            print("distinct helpers", hex(k), *(f"{v:#x}..{fdes[v]:#x}" for _, v in values))
fields = rows[0][1]
print("per body", len(fields), "fields", 4040-4*len(fields), "unmasked",
      sum(t.startswith("slot") for t, _ in fields.values()), "indirect calls")
print("common masked digest", sha256(rows[0][0]).hexdigest())
print("tables=9 entries=36 rejected=27")

# Keep the helper comparison strictly raw, one record per distinct destination tuple.
seen = set()
for k, (kind, addr) in fields.items():
    if kind != "direct":
        continue
    dests = tuple(r[1][k][1] for r in rows)
    if len(set(dests)) == 1 or dests in seen:
        continue
    seen.add(dests)
    helpers = [read(".text", a, fdes[a]-a) for a in dests]
    print("helper", *(f"{a:#x}:{len(b)}:{sha256(b).hexdigest()}" for a, b in zip(dests, helpers)))
    for j in (1, 2):
        if len(helpers[0]) != len(helpers[j]):
            print("extent mismatch", hex(dests[0]), hex(dests[j]))
            continue
        diff = [k for k, (x, y) in enumerate(zip(helpers[0], helpers[j])) if x != y]
        print("helper raw", hex(dests[0]), hex(dests[j]), len(helpers[0])-len(diff), "/", len(helpers[0]))
