"""Static #115 Body9 placement. Run via build.sh from repository root."""
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
out = Path(sys.argv[1])
packet = Path(__file__).parent
start, size = 0x581d360, 2244


def sha(b):
    return hashlib.sha256(b).hexdigest()


target = Path("artifacts/node/115/hl-node")
image = bytearray(target.read_bytes())
digest = sha(image)
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #3907 #115", digest, "capstone", cs.__version__, "elftools", elftools.__version__)
# The only ELF supplied to the resolver has a hole in .text.
offset = start - 4096
image[offset:offset+size] = bytes(size)
elf = ELFFile(io.BytesIO(image))
section = elf.get_section_by_name
text = section(".text")
assert text["sh_addr"] - text["sh_offset"] == 4096
for key in (".eh_frame", ".eh_frame_hdr", ".rodata"):
    assert section(key)["sh_addr"] == section(key)["sh_offset"]


def i32(a):
    if isinstance(a, bool) or a < 0:
        raise ValueError("i32 offset must be non-negative")
    return struct.unpack_from("<i", image, a)[0]


hdr = section(".eh_frame_hdr")["sh_addr"]
assert image[hdr:hdr+4] == bytes.fromhex("011b033b")
assert hdr+4+i32(hdr+4) == section(".eh_frame")["sh_addr"]


def frame(a):
    lo, hi = 0, i32(hdr+8)
    while lo < hi:
        mid = (lo+hi)//2
        row = hdr+12+8*mid
        pc = hdr+i32(row)
        if pc == a:
            f = hdr+i32(row+4)
            c = f+4-i32(f+4)
            assert i32(c+4) == 0 and image[c+8:c+10] == b"\x01z"
            assert f+8+i32(f+8) == a and i32(f+12) > 0
            return f, c, i32(f+12)
        if pc < a:
            lo = mid+1
        else:
            hi = mid
    raise ValueError(hex(a))


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(a, data):
    ins = {i.address: i for i in md.disasm(bytes(data), a)}
    assert sum(i.size for i in ins.values()) == len(data)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in ins
    return ins


def external(a):
    n = frame(a)[2]
    assert a+n <= start or a >= start+size
    return image[a-4096:a-4096+n]


def loop(a, site, stride):
    ins = decode(a, external(a))
    k = list(ins).index(site)
    block = list(ins.values())[k-3:k+7]
    assert [i.mnemonic for i in block] == ["mov"]*3 + [
        "call", "mov", "cmp", "jne", "add", "add", "jne"]
    assert block[1].op_str.startswith("rsi, ") and block[5].op_str == "rax, 8"
    assert block[7].op_str == block[1].op_str[5:] + ", " + hex(stride)
    assert block[-1].operands[0].imm == block[0].address
    assert ins[site].bytes[0] == 0xe8
    dest = ins[site].operands[0].imm
    print("loop", hex(a), hex(site), "stride", hex(stride), "calls", hex(dest))
    return dest


base = loop(0x5823210, 0x58233c9, 0x178)
assert base == start
pair = loop(0x5aaa810, 0x5aaa9d9, 16)
peer = 0x581f160
calls = {}
for ins in decode(peer, external(peer)).values():
    if ins.mnemonic == "call" and ins.bytes[0] == 0xe8:
        calls.setdefault(ins.operands[0].imm, []).append(ins.address)
assert pair not in calls
calls[pair] = [0x5aaa9d9]
# Select by role within disjoint call targets, never by a writer displacement.
roles = {
    "Block$": "<Block as Encode>", "BlockHeader$": "<BlockHeader as Encode>",
    "SigRef$": "signing signature", "Qc$": "<Qc as Encode>",
    "TcVote$": "<TcVote as Encode>", "Status$": "signing write_status",
    "PairTail$": "signing write_peer", "Timeout$": "Consensus timeout_write",
    "Tc$": "timeout certificate tc_buffer", "varint_usize": "varint_encode_u64::<VecWriter>",
    "PairMainSecond$": "Arc<{signature, Block, commit}>",
    "do_reserve_and_handle": "do_reserve_and_handle",
}
windows = [r for r in json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())
           ["windows"] if r["start"] in calls and r["target"] == "node115"]
bindings = {}
for key, label in roles.items():
    r, = [w for w in windows if label in w["label"]]
    a = r["start"]
    data = external(a)
    assert r["relocation_qualified"] and r["end"] == a+len(data)
    assert sha(data) == r["target_body_sha256"]
    bindings[key] = a
    print(key, hex(a), len(data), r["id"], "via", *map(hex, calls[a]))
assert set(bindings.values()) == calls.keys() and bindings["PairMainSecond$"] == pair
dyn = section(".rela.dyn")
syms = elf.get_section(dyn["sh_link"])
slot, = [r["r_offset"] for r in dyn.iter_relocations() if r["r_info_type"] == 6
         and syms.get_symbol(r["r_info_sym"]).name == "memcpy"]
print("memcpy GLOB_DAT", hex(slot))

objects = [ELFFile(p.open("rb")) for p in out.glob("body.body*.rcgu.o")]
(obj, code), = [(o, s) for o in objects for s in o.iter_sections()
                if s.name.startswith(".text.") and "Body9" in s.name]
table = obj.get_section_by_name(code.name.replace(".text.", ".rodata."))
eh = obj.get_section_by_name(".eh_frame")
records = []


def relocs(s):
    for r in obj.get_section_by_name(".rela"+s.name).iter_relocations():
        sym = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        assert sym["st_value"] == 0
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        off, kind, add = r["r_offset"], r["r_info_type"], r["r_addend"]
        records.append(f"{s.name.split('.')[1]}\t{off:#x}\t{kind}\t{add}\t{name}")
        assert s.data()[off:off+4] == bytes(4)
        yield off, kind, add, name


raw = code.data()
assert len(raw) == size
(out/"writer.hex").write_text(raw.hex()+"\n")
# Look for an aligned table whose first signed delta lands on arm zero.
arms = []
for off, kind, add, name in relocs(table):
    assert off == len(arms)*4 and kind == 2 and name == code.name
    arms.append(base+add-off)
assert len(set(arms)) == len(arms) == 9 and table.data() == bytes(36)
ro = section(".rodata")


def locate(data):
    matches = []
    for idx, (delta,) in enumerate(struct.iter_unpack("<i", data)):
        addr = ro["sh_addr"]+4*idx
        if addr+delta == arms[0] and 4*idx+36 <= len(data):
            offsets = struct.unpack_from("<9i", data, 4*idx)
            if [addr+d for d in offsets] == arms:
                matches.append(addr)
    return matches


jt, = locate(ro.data())
damaged = bytearray(ro.data())
damaged[jt-ro["sh_addr"]+32] ^= 1
assert not locate(damaged)
print("arm 8 delta xor 1: zero candidate tables")
print("unique 36-byte table", hex(jt), "arms", *map(hex, arms))

placed = bytearray(raw)
fields = {}
used = set()
for off, kind, add, name in relocs(code):
    assert add == -4
    if kind == 2:
        assert name == table.name
        value = jt
    elif kind == 9:
        assert name == "memcpy"
        value = slot
    else:
        assert kind == 4
        key, = [k for k in bindings if k in name]
        used.add(key)
        value = bindings[key]
    assert not fields.keys() & range(off-3, off+4)
    fields[off] = value
    struct.pack_into("<i", placed, off, value+add-base-off)
assert used == roles.keys() and len(fields) == 31
print("S+A-P", *[f"{k:x}->{v:x}" for k, v in fields.items()])
cfg = decode(base, placed)
assert all(a in cfg for a in arms)
assert cfg[base+0x42].mnemonic == "jmp" and cfg[base+0x42].op_str == "rax"
for tag, arm in enumerate(arms):
    pc = arm
    for _ in range(12):
        i = cfg[pc]
        if i.mnemonic == "mov" and i.op_str.startswith("byte ptr"):
            assert i.operands[1].type == cs.CS_OP_IMM and i.operands[1].imm == tag
            break
        assert i.mnemonic not in ("jmp", "call", "ret")
        pc += i.size
    else:
        raise AssertionError(tag)
print("nine fallthrough tag stores 0..8")
refs = {}
for i in cfg.values():
    if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM:
        refs[i.address-base+i.imm_offset] = i.operands[0].imm
    if any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP for o in i.operands):
        refs[i.address-base+i.disp_offset] = i.address+i.size+i.disp
assert refs == fields
print("CFG instructions", len(cfg), "displaced fields", len(refs))

f, c, n = frame(base)
assert n == size
(ref,) = list(relocs(eh))
assert ref == (32, 2, 0, code.name)
cie, fde = eh.data()[:24], bytearray(eh.data()[24:])
assert len(fde) == 72 and cie[8:12] == b"\x01zR\0" and cie[16] == 0x1b
assert cie == image[c:c+24] and fde[16] == 0
assert struct.unpack_from("<I", fde, 4)[0] == len(cie)+4
struct.pack_into("<Ii", fde, 4, f+4-c, base-f-8)
assert fde == image[f:f+72] and i32(f) == 68
print("CIE", hex(c), "24/24 zR, FDE", hex(f), "72/72 LSDA absent")
(out/"relocs.tsv").write_text("\n".join(records)+"\n")
print("unplaced", sha(raw), "prediction", sha(placed), flush=True)
# Reveal only after binding and decoding the entire prediction.
with target.open("rb") as stream:
    stream.seek(offset)
    actual = stream.read(size)
assert placed == actual
print("raw differences", sum(x != y for x,y in zip(raw,actual)), "exact 2244/2244")
for off in [*fields, 0x4b2]:
    damaged = bytearray(actual)
    damaged[off] ^= 1
    assert damaged != placed
print("rejected 31 field flips and non-field flip +0x4b2")
for file in ("writer.hex", "relocs.tsv"):
    assert (packet/file).read_bytes() == (out/file).read_bytes(), file
