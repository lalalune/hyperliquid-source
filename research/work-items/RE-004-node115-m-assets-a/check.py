"""Static comparison only. Both complete extents remain separate."""
import hashlib
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import fde_extents

packet = Path(__file__).resolve().parent
out = Path(sys.argv[1])
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
start, end = 0x46aae30, 0x46ab03e


def sha(data):
    return hashlib.sha256(data).hexdigest()


node = Path("artifacts/node/115/hl-node")
image = node.read_bytes()
assert sha(image) == digest
fde, = [f for f in fde_extents(image)[1] if f["start"] == start]
assert fde["section"] == ".text" and fde["end"] == end and fde["fde"] == 0xef3cf4
assert fde["lsda"] is None
with node.open("rb") as stream:
    e = ELFFile(stream)
    sections = [(s["sh_addr"], s["sh_size"], s["sh_offset"]) for s in e.iter_sections()
                if s["sh_addr"] and s["sh_type"] != "SHT_NOBITS"]
    rela = e.get_section_by_name(".rela.dyn").data()


def read(va, size):
    off, = [o+va-a for a, n, o in sections if a <= va and va+size <= a+n]
    return image[off:off+size]


target = read(start, end-start)
caller = read(0x22e9c96, 13)
assert caller[:9].hex() == "bf010000004889eee8"
assert 0x22e9ca3 + int.from_bytes(caller[9:], "little", signed=True) == start
refs = {slot: dst for slot, kind, dst in struct.iter_unpack("<QQq", rela)
        if kind == 8 and slot in (0x64e5a60, 0x6492f08, 0x64df620)}
assert refs == {0x64e5a60: 0x3c087b0, 0x6492f08: 0x432b6f, 0x64df620: 0x1680cbf}
assert read(refs[0x6492f08], 19) == b"l1/src/spot_meta.rs"
assert struct.unpack("<QII", read(0x6492f10, 16)) == (19, 590, 25)
with (out/"wire.o").open("rb") as stream:
    obj = ELFFile(stream)
    syms = obj.get_section_by_name(".symtab")
    sym, = [s for s in syms.iter_symbols() if "6encode17h" in s.name]
    sec = obj.get_section(sym["st_shndx"])
    source = sec.data()
    assert sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
    assert sym["st_size"] == len(source) == 508
    rel = obj.get_section_by_name(".rela"+sec.name)
    rows = [(r["r_offset"], r["r_info_type"], r["r_addend"],
             syms.get_symbol(r["r_info_sym"]).name) for r in rel.iter_relocations()]
assert [r[:3] for r in rows] == [(61,9,-4),(495,2,-4),(504,9,-4)]
assert "side_of" in rows[0][3] and "panic_bounds_check" in rows[2][3]
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def decode(data, base):
    ins = {i.address:i for i in md.disasm(data,base)}
    assert sum(i.size for i in ins.values()) == len(data)
    assert all(i.operands[0].imm in ins for i in ins.values() if i.group(CS_GRP_JUMP))
    return ins


def check(t, s):
    a, b = decode(t,start), decode(s,0)
    for pc, slot in [(0x46aae72,0x64e5a60),(0x46ab02e,0x6492f08),(0x46ab038,0x64df620)]:
        i = a[pc]
        assert pc+i.size+i.operands[-1].mem.disp == slot
    # Compare exact arithmetic runs bounded by instructions, without a mask.
    for pc, off, n in [(0x46aae54,31,19),(0x46aae93,91,47),(0x46ab022,480,7)]:
        assert pc in a and pc+n in a and off in b and off+n in b
        assert t[pc-start:pc-start+n] == s[off:off+n]
    for ins, pcs in [(a,[0x46aae7d,0x46aae83,0x46aaec9,0x46aaf18,0x46aaf70,0x46aaf91]),
                     (b,[0x46,0x4c,0x91,0xf4,0x11f,0x138])]:
        assert [ins[p].operands[-1].imm & ((1<<64)-1) for p in pcs] == [
            2,10,100000000,(1<<64)-100001,10000,110000]
    for ins, pc, dest in [(a,0x46aae8d,0x46ab022),(b,0x55,480)]:
        assert ins[pc].mnemonic == "jo" and ins[pc].operands[0].imm == dest
    return len(a),len(b)


counts = check(target, source)
print("FDE",hex(start),hex(end),len(target),sha(target))
print("STT_FUNC",len(source),sha(source),"instructions",counts)
print("caller",caller.hex(),"relative",[(hex(k),hex(v)) for k,v in sorted(refs.items())])
print("object relocations",rows)
for label, offset in [("multiply",0x4d),("saturation",0x76),("decode",0x13b)]:
    bad = bytearray(source)
    bad[offset] ^= 1
    try:
        check(target,bytes(bad))
    except AssertionError:
        print("rejected",label,hex(offset))
    else:
        raise ValueError(label)
(out/"body.bin").write_bytes(source)
report = dict(target_sha256=digest, target_hex=target.hex(), source_hex=source.hex(),
              object_relocations=rows, comparison_mode="extent-mismatch")
(out/"comparison.json").write_text(json.dumps(report,indent=2)+"\n", encoding="utf-8")
base = "research/work-items/"+packet.name+"/"
row = dict(id="node115-re004-wire-asset-46aae30",component="assets",target="node115",
           label="Asset to u32 wire number, unequal round-trip codegen (0x46aae30)",
           start=start,end=end,target_body_sha256=sha(target),comparison_mode="extent-mismatch",
           source_kind="first-party clean-room rebuild",evidence=base+"comparison.json",
           boundary_basis="Complete node .text FDE and unequal complete Rust STT_FUNC",
           source=dict(path=base+"body.bin",encoding="binary",offset=0,length=len(source),
                       body_sha256=sha(source)))
(out/"candidate.json").write_text(json.dumps(dict(windows=[row]),indent=2)+"\n", encoding="utf-8")
