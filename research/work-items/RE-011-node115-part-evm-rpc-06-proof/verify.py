"""Run from repository root with Python assertions enabled."""
from pathlib import Path
import hashlib
import json
import struct
import subprocess

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("requires assertions")
here = Path(__file__).resolve().parent
src = Path("src/node115-rpc-store-fifo")
out = Path("work/06")
out.mkdir(parents=True, exist_ok=True)
pin = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
stream = open("artifacts/node/115/hl-node", "rb")
assert hashlib.file_digest(stream, "sha256").hexdigest() == pin
print("static ELF", pin)
elf = ELFFile(stream)
rust = ["rustc", "+1.95.0"]
version = subprocess.check_output(rust + ["-Vv"], text=True)
assert "host: x86_64-unknown-linux-gnu" in version and "release: 1.95.0" in version
print(version.splitlines()[0])
flags = rust + ["--edition=2024", "-O", "-C", "overflow-checks=yes"]
lib = out / "libnode115_rpc_store_fifo.rlib"
subprocess.run(flags + ["--crate-name=node115_rpc_store_fifo", "--crate-type=lib",
                        src / "lib.rs", "-o", lib], check=True)
build = flags + [here / "search.rs", "--extern", f"node115_rpc_store_fifo={lib}"]
subprocess.run(build + ["--crate-type=lib", "--emit=obj", "-o", out / "probe.o"], check=True)
subprocess.run(build + ["--test", "-o", out / "boundary"], check=True)
run = subprocess.check_output([out / "boundary", "--test-threads=1"], text=True)
assert "test across_split ... ok" in run
print("across_split ok: empty + 256 probes per layout")
obj = ELFFile(open(out / "probe.o", "rb"))


def read(va, size):
    stream.seek(next(elf.address_offsets(va, size)))
    return stream.read(size)


hdr = elf.get_section_by_name(".eh_frame_hdr")
base = hdr["sh_addr"]
table = hdr.data()
assert table[:4] == bytes.fromhex("011b033b")
assert len(table) == 12 + 8 * struct.unpack_from("<I", table, 8)[0]
index = {base + pc: base + addr for pc, addr in struct.iter_unpack("<ii", table[12:])}
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def body(pc):
    addr = index[pc]
    size, delta, rel, length = struct.unpack("<IIiI", read(addr, 16))
    cie = addr + 4 - delta
    assert read(cie, 9)[8] == 1
    assert read(cie + 9, 4).startswith((b"zR\0", b"zPLR"))
    assert read(cie, 25)[16 if read(cie + 10, 1) == b"R" else 24] == 0x1b
    assert addr + 8 + rel == pc
    buf = read(pc, length)
    ins = list(decoder.disasm(buf, pc))
    assert sum(i.size for i in ins) == length
    starts = {i.address for i in ins}
    branches = [i for i in ins if i.group(cs.CS_GRP_JUMP)]
    for i in branches:
        assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts
    print(f"FDE {addr:#x} {pc:#x}+{length} branches={len(branches)}")
    return ins, buf, read(addr, size + 4), cie


def calls(pc, dest, count):
    ins = body(pc)[0]
    edges = [i for i in ins if i.mnemonic == "call" and
             i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm == dest]
    assert len(edges) == count
    for i in edges:
        print(f"{i.address:#x} {i.bytes.hex()} call {dest:#x}")


dyn = elf.get_section_by_name(".rela.dyn")
symbols = elf.get_section(dyn["sh_link"])
slot, = [r["r_offset"] for r in dyn.iter_relocations() if r["r_info_type"] == 6
         and symbols.get_symbol(r["r_info_sym"]).name == "memcmp"]
print(f"R_X86_64_GLOB_DAT memcmp {slot:#x}")
frames = obj.get_section_by_name(".eh_frame").data()
print("object .eh_frame", frames.hex())


def compare(raw, target, fields):
    # Compare every field as an integer and every intervening byte literally.
    pos = 0
    for off, expected in sorted(fields):
        assert pos <= off and raw[pos:off] == target[pos:off], "literal"
        assert struct.unpack_from("<i", target, off)[0] == expected, "placement"
        pos = off + 4
    assert raw[pos:] == target[pos:], "literal"


def reject(raw, target, fields, reason):
    try:
        compare(raw, target, fields)
    except AssertionError as error:
        assert str(error) == reason
        return
    raise AssertionError("corruption accepted")


for name, mutation, entry, remove, n, pc in [
    ("tx", 0x57e69b0, 0x4dccbc0, 0x4ddd570, 2, 0x57f5ee0),
    ("block", 0x57e6d40, 0x4dcae10, 0x4ddf0e0, 1, 0x57fb730),
]:
    calls(mutation, entry, 1)
    calls(mutation, remove, n)
    calls(entry, pc, 1)
    calls(remove, pc, 1)
    ins, target, fde, cie = body(pc)
    section = ".text." + name
    raw = obj.get_section_by_name(section).data()
    print(section, raw.hex())
    prior = "alt-l1map-rows" if name == "tx" else "foundation-map-wide"
    records = here.parent / ("RE-001-node115-" + prior) / "records.json"
    row, = [v for v in json.loads(records.read_text())["records"] if v["start"] == pc]
    assert hashlib.sha256(raw).hexdigest() == row["source_body_sha256"]
    assert hashlib.sha256(target).hexdigest() == row["target_body_sha256"]
    print(prior, "object SHA256", row["source_body_sha256"])
    assert len(raw) == len(target)
    rela = obj.get_section_by_name(".rela" + section)
    syms = obj.get_section(rela["sh_link"])
    fields = []
    for r in rela.iter_relocations():
        off = r["r_offset"]
        assert (r["r_info_type"], syms.get_symbol(r["r_info_sym"]).name,
                r["r_addend"]) == (9, "memcmp", -4)
        assert raw[off:off+4] == bytes(4)
        fields.append((off, slot + r["r_addend"] - (pc + off)))
        i, = [i for i in ins if i.address + i.disp_offset == pc + off and i.disp_size == 4]
        print(f"+{off} GOTPCREL memcmp -4 | {i.address:#x} {i.mnemonic} {i.op_str}")
    assert len(fields) == 5
    compare(raw, target, fields)
    diff = sum(x != y for x, y in zip(raw, target))
    assert diff == 15
    print(f"{name} raw={len(raw)-diff}/{len(raw)} placed={len(raw)}/{len(raw)}")
    frame_rel = obj.get_section_by_name(".rela.eh_frame")
    sym = obj.get_section(frame_rel["sh_link"])
    r, = [r for r in frame_rel.iter_relocations()
          if obj.get_section(sym.get_symbol(r["r_info_sym"])["st_shndx"]).name == section]
    assert (r["r_info_type"], r["r_addend"]) == (2, 0)
    off = r["r_offset"]
    assert frames[:24] == read(cie, 24)
    assert struct.unpack_from("<I", frames, off-4)[0] == off-4
    record = frames[off-8:off-8+len(fde)]
    addr = index[pc]
    placements = [(4, addr+4-cie), (8, pc-(addr+8))]
    compare(record, fde, placements)
    print(f".eh_frame+{off} PC32 {section} +0 CIE={cie:#x} FDE={len(fde)} exact")
    bad = bytearray(target)
    bad[fields[0][0]] ^= 8
    reject(raw, bad, fields, "placement")
    bad = bytearray(target)
    k = target.index(bytes.fromhex("ba20000000"))
    bad[k+1] = 31
    reject(raw, bad, fields, "literal")
    bad = bytearray(fde)
    bad[8] ^= 1
    reject(record, bad, placements, "placement")
    print(f"rejected wrong GOT displacement, key width 31 at {pc+k:#x}, shifted FDE PC")
