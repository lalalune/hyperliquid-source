"""Run at repository root. Only the reconstructed Rust tests execute."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Run with assertions enabled")
packet = Path(__file__).parent
src = Path("src/node115-risk-oracle-scaled-value")
out = Path("work/risk49")
out.mkdir(exist_ok=True, parents=True)
sha = lambda b: hashlib.sha256(b).hexdigest()
image = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(image) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
elf = ELFFile(io.BytesIO(image))
assert elf["e_machine"] == "EM_X86_64"
print("node115", sha(image), "capstone", cs.__version__, "pyelftools", elftools.__version__)
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
segments = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]


def read(a, n):
    off, = [s["p_offset"] + a - s["p_vaddr"] for s in segments
            if s["p_vaddr"] <= a and a+n <= s["p_vaddr"]+s["p_filesz"]]
    return image[off:off+n]


def rel32(a):
    return a + 4 + struct.unpack("<i", read(a, 4))[0]


def frame(f):
    n, back, delta, size = struct.unpack("<IIiI", read(f, 16))
    cie = f+4-back
    assert cie in (0xca6ed8, 0x103d604)
    assert read(cie+4, 4) == bytes(4)
    assert read(cie+(16 if cie == 0xca6ed8 else 24), 1) == b'\x1b'
    start = f+8+delta
    body = read(start, size)
    ins = {i.address: i for i in decoder.disasm(body, start)}
    assert sum(i.size for i in ins.values()) == size
    branches = [i.operands[0].imm for i in ins.values()
                if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.x86.X86_OP_IMM]
    assert all(t in ins for t in branches if start <= t < start+size)
    print("FDE", hex(f), hex(start), size, sha(body), "direct branches", len(branches))
    return start, body, ins, read(f, n+4)


def xref(i):
    assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + i.disp


def show(i):
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)


relative = {a: v for a, info, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
            if info == 8}
base, target, code, unwind = frame(0xebcc40)
search, ring, _, ring_unwind = frame(0xed01f0)
peer, _, peer_code, _ = frame(0xe540e4)
panic, panic_body, _, _ = frame(0xcc3078)
assert (base, search, peer, panic) == (0x4485840, 0x45547e0, 0x3c48800, 0x1680cbf)
show(peer_code[peer+187])
assert peer_code[peer+187].mnemonic == "call"
helper = rel32(peer+188)
assert helper == search
row, = [w for w in json.loads(Path("research/byte-windows/dep-rust-core-01.json").read_text())["windows"]
        if w["start"] == panic]
source = row["source"]
with open(source["path"], "rb") as f:
    f.seek(source["offset"])
    assert f.read(source["length"]) == panic_body
slot, = [a for a, v in relative.items() if v == panic]
path = b"l1/src/clearinghouse/oracle/oracle.rs"
locations = [a for a, v in relative.items() if 0x63f3c20 <= a < 0x64df248 and read(a+8, 16) == struct.pack("<QII", len(path), 433, 18)
             and read(v, len(path)) == path]
_, _, sibling, _ = frame(0xebcc74)
for a in (0x4486819, 0x4486847, 0x44868d7, 0x44868e1):
    show(sibling[a])
location = xref(sibling[0x44868d7])
assert location in locations and xref(sibling[0x44868e1]) == slot
print("equivalent Location records", len(locations))
print("Location", hex(location), hex(relative[location]), path.decode(), "433:18",
      "panic slot", hex(slot))
for off in (0xef, 0x155-3, 0x15b-2):
    show(code[base+off])


def cap_path(f):
    start, body, ins, _ = frame(f)
    call, = [a for a, i in ins.items() if i.mnemonic == "call" and i.disp
             and relative.get(xref(i)) == base]
    assert xref(ins[call]) == 0x64e7ca0
    print("call", hex(call), "via", hex(xref(ins[call])), "to", hex(base))
    at = lambda off: ins[call+off]
    for off in (-0x30, -0x26, -0x13, 0, 6, 0x13, 0x18, 0x79, 0x93, 0x96, 0xb3):
        show(at(off))
    for offset, op, dest in [(-44, 'jne', 0xa3), (-25, 'jae', 0x405), (-12, 'jb', 0x687),
                             (10, 'jne', 0x2b9), (0x96, 'jge', 0xa5), (0x98, 'jmp', 0x2b9)]:
        i = at(offset)
        assert i.mnemonic == op and i.operands[0].imm == call+dest
    assert at(-38).operands[1].imm == (2**64-1)//20
    assert at(-19).operands[1].imm == 1_000_000
    assert at(0xb3).mnemonic == "call"
    assert at(0xb3).operands[0].imm == (0x2dbefa0 if f == 0x118c898 else 0x4dd3d10)
    assert at(0x13).op_str == "xmm0, rdx" and at(0x93).op_str == "rbp, rcx"
    constants = [struct.unpack("<d", read(xref(at(k)), 8))[0] for k in (24, 69, 87, 101)]
    assert constants == [0.5, -2**63, 2**63, 2**63-1024]
    print("f64", constants)
    error = call+0x2b9
    loads = [i for a, i in ins.items() if error+0x1a <= a < error+0x47 and i.disp
             and i.operands[-1].type == cs.x86.X86_OP_MEM
             and i.operands[-1].mem.base == cs.x86.X86_REG_RIP]
    message = b"".join(read(xref(i), 16) for i in reversed(loads))
    assert ins[error+0x47].operands[-1].imm == int.from_bytes(b"rest", "little")
    assert message+b"rest" == b"Open interest cap must be at least half of the current open interest"
    assert ins[error+0x53].operands[-1].imm == 0xf0
    print("error", hex(error), hex(xref(loads[-1])), "tag 0xf0")
    # Compare the entire gate through the last argument move by decoded operands.
    return [(a-call, i.mnemonic, xref(i) if i.disp and i.operands[-1].type == cs.x86.X86_OP_MEM
             and i.operands[-1].mem.base == cs.x86.X86_REG_RIP else
             i.operands[0].imm-call if i.group(cs.CS_GRP_JUMP) else i.op_str)
            for a, i in ins.items() if call-48 <= a < call+0xb3]


first = cap_path(0x118c898)
assert cap_path(0x135ca38) == cap_path(0x135ca8c) == first
print("three caller gates agree", len(first), "instructions")


def run(*args):
    print("$", *args)
    result = subprocess.check_output([str(x) for x in args], text=True)
    print(result.split("; finished in")[0].strip())


rust = ["rustc", "+1.95.0"]
run(*rust, "-V")
flags = rust + ["--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes"]
run(*flags, "--test", src/"cap.rs", "-o", out/"cap-test")
run(out/"cap-test", "--test-threads=1")
original = (src/"main.rs").read_text()
assert sha(original.encode()) == "bb463d7f8dfa42989924d5269d4f37a9c47694b4ab4087ef5197dde15aded2b3"
# Preserve the earlier packet's pinned input. Change only the search wrapper hint.
hint = "#[inline(never)]\nfn value_ring_search"
assert original.count(hint) == 1
probe = out/"probe.rs"
probe.write_text(original.replace(hint, hint.replace("never", "always")))
print("probe sha256", sha(probe.read_bytes()))
run(*flags, "--crate-name", "recon", "-Crelocation-model=pie", "-Ccodegen-units=16",
    "-Clto=thin", "-Csave-temps", "--emit=link", "--out-dir", out, probe)
objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(out.glob("recon.recon.*.rcgu.o"))]


def compiled(name, target_frame):
    (obj, symbol), = [(o, sym) for o in objects for sym in o.get_section_by_name(".symtab").iter_symbols()
                      if name in sym.name and sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]]
    sec = obj.get_section(symbol["st_shndx"])
    assert symbol["st_value"] == 0 and symbol["st_size"] == sec.data_size
    print(symbol.name, sec.data_size, sec.data().hex())
    syms = obj.get_section_by_name(".symtab")

    def relocs(section):
        rs = obj.get_section_by_name(".rela"+section)
        if rs is None:
            return []
        result = []
        for r in rs.iter_relocations():
            sym = syms.get_symbol(r["r_info_sym"])
            label = sym.name or obj.get_section(sym["st_shndx"]).name
            result.append((r["r_offset"], r["r_info_type"], r["r_addend"], label))
        return result

    (pos, kind, add, label), = [r for r in relocs(".eh_frame") if r[3] == sec.name]
    assert (kind, add) == (2, 0)
    eh = obj.get_section_by_name(".eh_frame").data()
    start = pos-8
    raw = eh[start:start+4+struct.unpack_from("<I", eh, start)[0]]
    assert eh[:24] == read(0xca6ed8, 24) and raw[8:12] == bytes(4)
    assert start+4-struct.unpack_from("<I", raw, 4)[0] == 0
    print("eh_frame", raw.hex(), "R_X86_64_PC32", pos, label, add,
          "target", target_frame.hex())
    assert raw[12:16] == target_frame[12:16] == struct.pack("<I", sec.data_size)
    padding = 4 if name == "binary_search_by" else 0
    assert raw[12:] == target_frame[12:] + bytes(padding)
    assert len(raw) == len(target_frame) + padding
    fields = relocs(sec.name)
    print("text RELA", fields)
    if name == "scaled_value":
        loc = fields[1][3]
        record = obj.get_section_by_name(loc).data()
        ptr, size, line, column = struct.unpack("<QQII", record)
        (off, typ, addend, data), = relocs(loc)
        assert (off, typ, addend, ptr) == (0, 1, 0, 0)
        local = obj.get_section_by_name(data).data()[:size]
        assert local == str(probe).encode() and (line, column) == (75, 27)
        print("object Location", record.hex(), relocs(loc), local.decode(), line, column)

    return symbol.name, sec.data(), fields


ring_sym, built_ring, empty = compiled("binary_search_by", ring_unwind)
assert not empty and built_ring == ring
_, built, fields = compiled("scaled_value", unwind)
assert [(p, k, a) for p, k, a, _ in fields] == [(240, 4, -4), (341, 2, -4), (347, 9, -4)]
assert fields[0][3] == ring_sym and fields[1][3].startswith(".data.rel.ro.")
assert row["label"].endswith(" "+fields[2][3]) and "panic_bounds_check" in fields[2][3]
dest = {4: helper, 2: location, 9: slot}
print("raw differences", [i for i, (a, b) in enumerate(zip(built, target)) if a != b])


def validate(data, placement):
    assert len(data) == len(built)
    cursor = 0
    for offset, kind, addend, _ in fields:
        assert data[cursor:offset] == built[cursor:offset], "instruction"
        assert built[offset:offset+4] == bytes(4)
        expected = placement[kind]+addend-(base+offset)
        assert struct.unpack_from("<i", data, offset)[0] == expected, "relocation"
        cursor = offset+4
    assert data[cursor:] == built[cursor:]


validate(target, dest)
for p, k, a, _ in fields:
    print("field", p, "ELF type", k, "destination", hex(dest[k]), "S+A-P", dest[k]+a-(base+p))
print("339 fixed + 12 placement bytes verified; 289 raw search bytes verified")
for label, index, placements, reason in [
        ("multiply opcode", 0x136, dest, "instruction"),
        ("call displacement", 240, dest, "relocation"),
        ("alternate Location", None, {**dest, 2: next(x for x in locations if x != location)}, "relocation")]:
    sample = bytearray(target)
    if index is not None:
        sample[index] ^= 1
    try:
        validate(sample, placements)
    except AssertionError as exc:
        assert str(exc) == reason
        print("rejected", label, reason)
    else:
        raise AssertionError(label)
