# SPDX-License-Identifier: MIT
"""Static comparison only. Run from the repository root."""
from hashlib import file_digest, sha256
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
A, V, I = 0x38d9ee0, 0x434f660, 0x3ce4890
folder, mode = Path(sys.argv[1]), sys.argv[2]
assert mode in ("pic", "pie")
node = open("artifacts/node/115/hl-node", "rb")
digest = file_digest(node, "sha256").hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, mode)
text = ELFFile(node).get_section_by_name(".text")


def native(addr, size):
    off = addr - text["sh_addr"]
    assert 0 <= off <= text["sh_size"] - size
    node.seek(text["sh_offset"] + off)
    return node.read(size)


def dest(data, pc, field):
    return pc + field + 4 + unpack_from("<i", data, field)[0]


def compare(label, data, target, fields):
    mask = set()
    for off, kind, addend in fields:
        assert (kind, addend) in {(2, -4), (2, 0), (2, 4), (4, -4), (9, -4)}
        assert data[off:off+4] == bytes(4)
        mask.update(range(off, off+4))
    assert len(mask) == 4 * len(fields)
    raw = [i for i, (a, b) in enumerate(zip(data, target)) if a != b]
    diff = [i for i in raw if i not in mask]
    n = min(len(data), len(target))
    valid = n - sum(i < n for i in mask)
    print(label, len(data), sha256(data).hexdigest(), "raw equal", n-len(raw), "/", n,
          "nonrel equal", valid-len(diff), "/", valid, "first", hex(diff[0]) if diff else "-")
    print("fields (hex offset/type/addend)", " ".join(f"{o:x}/{k}/{a}" for o,k,a in fields))
    return diff


def region(data, call):
    # First price zero test through the return-tag rejection branch.
    start = call - 59
    size = 5 if data[call] == 0xe8 else 6
    part = data[start:call+size+10]
    ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(part, start))
    assert sum(x.size for x in ins) == len(part)
    assert ins[0].mnemonic == "test" and ins[0].op_str == "rax, rax"
    assert ins[-3].address == call and ins[-3].mnemonic == "call"
    assert ins[-2].mnemonic == "cmp" and ins[-2].op_str == "rax, 1"
    assert ins[-1].mnemonic == ins[-8].mnemonic == "jne"
    assert ins[-1].op_str == ins[-8].op_str
    print("region", hex(start), part.hex(), "reject", ins[-1].op_str)
    return part[:59], part[59:-14], part[-10:]


def local(data, call):
    pieces = region(data, call)
    for label, a, b in zip(("pre", "opcode", "post"), pieces, reference):
        print(label, "equal", sum(x == y for x,y in zip(a,b)), "/", max(len(a),len(b)),
              "different offsets", [i for i in range(max(len(a),len(b))) if a[i:i+1] != b[i:i+1]])


selector, helper = native(A, 2816), native(V, 297)
print("target hashes", sha256(selector).hexdigest(), sha256(helper).hexdigest())
assert selector[0x614] == selector[0x927] == 0xe8
assert dest(selector, A, 0x615) == V and dest(selector, A, 0x928) == I
reference = region(selector, 0x614)
print("target insert", selector[0x927:0x92c].hex(), hex(I))
if mode == "pic":
    prior = Path("research/work-items/RE-004-i3908-spot-dust-caller")
    row = json.loads((prior / "proof.json").read_text(encoding="utf-8"))["builds"]["10"]["filter"]
    old = (prior / "negative.bin").read_bytes()[row["offset"]:][:row["size"]]
    assert len(old) == 2829 and sha256(old).hexdigest() == row["sha256"]
    fields = [(r["offset"], r["type"], r["addend"]) for r in row["relocations"]]
    assert (0x5ff, 9, -4) in fields and old[0x5fd:0x5ff] == b"\xff\x15"
    compare("retained10", old, selector, fields)
    local(old, 0x5fd)

obj = ELFFile(open(folder / (mode + ".o"), "rb"))
assert obj["e_machine"] == "EM_X86_64" and obj["e_type"] == "ET_REL"
symbols = obj.get_section_by_name(".symtab")


def body(pattern):
    (sym,) = [x for x in symbols.iter_symbols() if pattern in x.name and x["st_info"]["type"] == "STT_FUNC"]
    sec = obj.get_section(sym["st_shndx"])
    assert sym["st_value"] == 0 and sym["st_size"] == sec["sh_size"]
    rel = obj.get_section_by_name(".rela" + sec.name)
    assert rel["sh_info"] == sym["st_shndx"]
    rows = [(r["r_offset"], r["r_info_type"], r["r_addend"], r["r_info_sym"])
            for r in rel.iter_relocations()]
    return sym, sec.data(), rows


_, data, rels = body("4Dust6filter17h")
val, code, refs = body("6filter5value17h")
insert, inscode, _ = body("6insert17h")
assert compare("filter", data, selector, [r[:3] for r in rels])[0] == 13
assert len(code) == 297 and [r[:3] for r in refs] == [
    (0xe5, 2, -4), (0xeb, 9, -4), (0x108, 2, -4), (0x10e, 9, -4)]
assert not compare("value", code, helper, [r[:3] for r in refs])
print("value object", code.hex())
print("value native", helper.hex())
for off, kind, _, idx in refs:
    symbol = symbols.get_symbol(idx)
    if kind == 9:
        assert "unwrap_failed" in symbol.name and dest(helper, V, off) == 0x64df830
    print("value field", hex(off), kind, symbol.name or "section", hex(dest(helper, V, off)))


def edge(sym, where, expected):
    ((off, kind, addend, idx),) = [r for r in rels if symbols.get_symbol(r[3]).name == sym.name]
    assert symbols.get_symbol(idx)["st_shndx"] == sym["st_shndx"]
    opcode = b"\xe8" if mode == "pie" else b"\xff\x15"
    assert kind == (4 if mode == "pie" else 9) and addend == -4
    site = off - len(opcode)
    assert data[site:off] == opcode
    print(sym.name, sym["st_size"], hex(site), data[site:off+4].hex(), "type", kind, "field", hex(off))
    if mode == "pie":
        # Place only the call instruction at the native PC, not the selector.
        def encode(s):
            return opcode + pack("<i", s + addend - (A + where + 1))
        assert encode(expected) == selector[where:where+5]
        assert encode(expected+1) != selector[where:where+5]
        print("conditional", hex(A+where), encode(expected).hex(), hex(expected), "destination+1 rejected")
    return site


call = edge(val, 0x614, V)
local(data, call)
edge(insert, 0x927, I)
assert len(inscode) != 270
assert call == 0x5cd and len(data) == 2527
print("selector and insert unmatched")
