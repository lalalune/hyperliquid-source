# SPDX-License-Identifier: MIT
"""Run from the repository root. Only the reconstructed Rust runs."""
import hashlib
import json
import struct
import subprocess
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Assertions required")
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
root = Path("research/work-items/RE-007-i3916-risk-relocations-wave1")
crate = Path("src/node115-risk-question-rmp")
build = Path("work/r43")
target = Path("artifacts/node/115/hl-node")
blob = target.read_bytes()
assert hashlib.sha256(blob).hexdigest() == sha
print("node115", sha, "capstone", cs.__version__, "pyelftools", elftools.__version__)
print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
subprocess.run(["cargo", "+1.95.0", "rustc", "--manifest-path", str(crate/"Cargo.toml"),
                "--target-dir", str(build.resolve()), "-j2", "--offline", "--locked",
                "--release", "--bin", "risk_question_rmp", "-q", "--", "-C", "save-temps"],
               check=True)
spec, buf_spec, tag, question, buf_question = starts = (
    0x3c03730, 0x3c03900, 0x3c057a0, 0x3c0bfe0, 0x3c0c360)
types = ["QuestionSpec", "QuestionSpec", "TaggedName", "Question", "Question"]
rows = {r["start"]: r for r in json.loads((root/"comparison.json").read_text())["records"]}
baseline = (root/"placed.bin").read_bytes()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
with target.open("rb") as stream:
    elf = ELFFile(stream)
    sections = {k: elf.get_section_by_name(k).header for k in
                (".text", ".rodata", ".eh_frame", ".eh_frame_hdr")}


def read(section, va, n):
    h = sections[section]
    offset = va - h.sh_addr
    assert 0 <= offset <= h.sh_size - n
    i = h.sh_offset + offset
    return blob[i:i+n]


hdr = sections[".eh_frame_hdr"].sh_addr
assert read(".eh_frame_hdr", hdr, 4) == bytes.fromhex("011b033b")
count, = struct.unpack("<I", read(".eh_frame_hdr", hdr+8, 4))


def extent(va):
    lo, hi = 0, count
    while lo < hi:
        k = (lo+hi)//2
        start, ptr = struct.unpack("<ii", read(".eh_frame_hdr", hdr+12+8*k, 8))
        if hdr+start < va:
            lo = k+1
        elif hdr+start > va:
            hi = k
        else:
            fde = hdr+ptr
            size, cie, rel, n = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
            assert 12 <= size < 0xffffffff and cie and fde+8+rel == va and n
            return n
    raise ValueError(hex(va))


def decode(va):
    body = read(".text", va, extent(va))
    ins = {i.address: i for i in md.disasm(body, va)}
    assert sum(i.size for i in ins.values()) == len(body)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            dest = i.operands[0].imm
            assert dest in ins or (i.mnemonic == "jmp" and not va <= dest < va+len(body))
    return ins


def call(ins, site):
    i = ins[site]
    assert i.mnemonic == "call" and i.bytes[0] == 0xe8
    print(hex(site), i.bytes.hex(), i.mnemonic, i.op_str)
    return i.operands[0].imm


def keys(va, expected, reader=read):
    ins = list(decode(va).values())
    out = {}
    for k, i in enumerate(ins):
        if i.mnemonic != "lea" or not i.op_str.startswith("rsi, [rip "):
            continue
        length = ins[k+2]
        assert length.mnemonic == "mov" and length.op_str.startswith("edx, ")
        n = length.operands[1].imm
        addr = i.address+i.size+i.operands[1].mem.disp
        key = reader(".rodata", addr, n)
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str, hex(addr), key)
        out[key] = addr
    if list(out) != expected.split():
        raise ValueError("incorrect JSON key sequence")
    return out


pool = keys(0x3c0c1e0, b"N D u o so")
assert keys(0x3c03c10, b"N D u o") == {k: pool[k] for k in b"N D u o".split()}
pool.update(keys(0x3c05360, b"t n"))
# Supply a truncated real two-byte key as a corrupt data input.
def truncated(section, va, n):
    data = read(section, va, n)
    return data[:-1] if va == pool[b"so"] else data


try:
    keys(0x3c0c1e0, b"N D u o so", truncated)
except ValueError as exc:
    assert str(exc) == "incorrect JSON key sequence"
    print("rejected truncated so key")
else:
    raise AssertionError("accepted corrupt peer")

pairs = decode(0x413e790)
other = decode(0x415e620)
uint = call(pairs, 0x413e917)
assert uint == call(other, 0x415e85d) and extent(uint) == 626
assert call(pairs, 0x413e933) == spec and call(other, 0x415e8ae) == question


def objects():
    for obj in sorted((build/"release/deps").glob("risk_question_rmp-*.risk_question_rmp.*.rcgu.o")):
        with obj.open("rb") as stream:
            elf = ELFFile(stream)
            syms = elf.get_section_by_name(".symtab")
            for sym in syms.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                for va, ty in zip(starts, types):
                    if sym["st_size"] != rows[va]["size"] or f"book..{ty}$GT$9serialize" not in sym.name:
                        continue
                    section = elf.get_section(sym["st_shndx"])
                    assert sym["st_value"] == 0 and section.data_size == sym["st_size"]
                    rels = {}
                    for r in elf.get_section_by_name(".rela"+section.name).iter_relocations():
                        s = syms.get_symbol(r["r_info_sym"])
                        kind = r["r_info_type"]
                        assert kind in (2, 4) and r["r_addend"] == -4
                        key = None
                        name = s.name
                        if kind == 2:
                            data = elf.get_section(s["st_shndx"])
                            name = name or data.name
                            pos = s["st_value"]
                            key = data.data()[pos:pos+(s["st_size"] or data.data_size)]
                            assert key in pool, key
                        rels[r["r_offset"]] = (kind, name, key)
                    yield va, (sym.name, section.data(), rels)


built = list(objects())
assert sorted(v for v, _ in built) == list(starts)
built = dict(built)
# Only the two Question bodies supply sequence helper anchors. Both stay
# unresolved for their own sequence calls, including the exported anchors.
shared = {}
for va in (question, buf_question):
    seq = [(off, name) for off, (_, name, _) in built[va][2].items() if "collect_seq" in name]
    assert len(seq) == 2
    ins = decode(va)
    for off, name in seq:
        shared[name] = call(ins, va+off-1)
        assert extent(shared[name]) == 589
assert len(set(shared.values())) == len(shared) == 4


def displacement(dest, place):
    return struct.pack("<i", dest-4-place)


def equal(a, b):
    assert len(a) == len(b)
    return sum(x == y for x, y in zip(a, b))


total = [0]*5
for va in starts:
    row = rows[va]
    symbol, obj, rels = built[va]
    n = extent(va)
    assert n == len(obj) and row["target_sha256"] == sha
    print(hex(va), "FDE", n, symbol)
    print("ELF", obj.hex())
    old = baseline[row["placed_offset"]:row["placed_offset"]+n]
    assert hashlib.sha256(old).hexdigest() == row["placed_body_sha256"]
    prior = {r["offset"]: r["destination"] for r in row["fields"]}
    todo = {r["offset"] for r in row["relocations"]}
    assert set(rels) == prior.keys() | todo and not prior.keys() & todo
    parts, left, new = [], [], {}
    cursor = 0
    for off, (kind, name, key) in sorted(rels.items()):
        assert cursor <= off and obj[off:off+4] == bytes(4)
        parts.append(obj[cursor:off])
        cursor = off+4
        if off in prior:
            dest = prior[off]
        elif kind == 2:
            dest = pool[key]
        elif "write_uint" in name:
            dest = uint
        else:
            assert "collect_seq" in name and name in shared
            dest = shared[name] if va in (spec, buf_spec) else None
        print(f"+{off:x} {kind} -4", name, key or "", hex(dest) if dest else "open")
        if dest is None:
            left.append(off)
            parts.append(obj[off:cursor])
        else:
            parts.append(displacement(dest, va+off))
            if off in todo:
                new[off] = dest
        assert old[off:cursor] == (parts[-1] if off in prior else bytes(4))
    changed = {o+j for o in prior for j in range(4)}
    assert all(a == b for k, (a, b) in enumerate(zip(obj, old)) if k not in changed)
    parts.append(obj[cursor:])
    predicted = b"".join(parts)
    actual = read(".text", va, n)
    ins = decode(va)
    for off, dest in new.items():
        i = ins[va+off-(3 if rels[off][0] == 2 else 1)]
        assert i.mnemonic == ("lea" if rels[off][0] == 2 else "call")
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
        assert displacement(dest+1, va+off) != actual[off:off+4]
    mask = {o+j for o in left for j in range(4)}
    assert all(x == y for k, (x, y) in enumerate(zip(predicted, actual)) if k not in mask)
    before, after = equal(old, actual), equal(predicted, actual)
    print(hex(va), "before after size new open", before, after, n, len(new), left)
    total = [a+b for a, b in zip(total, (before, after, n, len(new), len(left)))]
assert total == [2769, 2840, 2852, 19, 4]
print("total", total, "all 19 shifted destinations rejected")
