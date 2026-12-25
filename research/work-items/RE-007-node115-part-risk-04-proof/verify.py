"""Predict share's PC-relative fields from the caller before opening share's text."""
import hashlib
import io
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
from capstone.x86_const import X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")
ROOT = Path(__file__).resolve().parents[3]
os.chdir(ROOT)
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def build():
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    assert version.startswith("rustc 1.95.0 ")
    print(version, "capstone", cs.__version__)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked",
                        "--release", "-j2", "-q", "--manifest-path",
                        "src/node115-risk-ntl-share/Cargo.toml", "--bin", "recon"],
                       env=dict(os.environ, CARGO_TARGET_DIR=str(Path(tmp).resolve()),
                                RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"),
                       check=True)
        obj, = Path(tmp).glob("release/deps/recon-*ntl_share_l1*-cgu.*.rcgu.o")
        return ELFFile(io.BytesIO(obj.read_bytes()))


def decode(data, start):
    ins = list(md.disasm(data, start))
    assert sum(i.size for i in ins) == len(data)
    starts = {i.address for i in ins}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts
    return ins


def fde(addr):
    size, back, delta, extent = struct.unpack("<IIiI", read(".eh_frame", addr, 16))
    cie = addr + 4 - back
    header = read(".eh_frame", cie, 24)
    assert size >= 12 and header[4:9] == bytes(4) + b"\x01"
    assert (header[9:17] == b"zR\0\x01\x78\x10\x01\x1b" or
            (header[9:18] == b"zPLR\0\x01\x78\x10\x07" and header[23] == 0x1b))
    start = addr + 8 + delta
    print(f"FDE {addr:#x} cie={cie:#x} {start:#x}..{start+extent:#x}")
    return start, extent


def read(section, va, size):
    s = elf.get_section_by_name(section)
    d = va - s["sh_addr"]
    assert 0 <= d and d + size <= s["sh_size"]
    offset = s["sh_offset"] + d
    return image[offset:offset+size]


# Map independent Rust source locations to roles by source expression.
roles = {74: ("ctx.rows[", "clearinghouse/oracle/oracle.rs", 433, 18, "panic_bounds_check"),
         75: (".unwrap()", "clearinghouse/clearinghouse.rs", 179, 98, "unwrap_failed"),
         34: ("Location::caller()", "qtys/impl_ntl.rs", 70, 1, "quantity_alert")}


def peer_bindings(peer):
    constants, locations, slots = {}, {}, {}
    for i, nxt in zip(peer, peer[1:]):
        if not any(o.type == cs.CS_OP_MEM and o.mem.base == X86_REG_RIP for o in i.operands):
            continue
        dest = i.address + i.size + i.disp
        if i.mnemonic in ("movq", "movapd", "movsd", "ucomisd"):
            constants[dest] = read(".rodata", dest, 16)
            print(f"peer {i.address:x} {i.mnemonic} {i.op_str} -> {dest:x}")
        if i.mnemonic != "lea":
            continue
        n, line, col = struct.unpack("<QII", read(".data.rel.ro", dest+8, 16))
        path = read(".rodata", relative[dest], n).decode()
        role, = [name for _, file, ln, c, name in roles.values()
                 if (path, line, col) == ("l1/src/"+file, ln, c)]
        assert nxt.mnemonic == "call" and nxt.operands[0].mem.base == X86_REG_RIP
        slot = nxt.address + nxt.size + nxt.disp
        read(".got", slot, 8)
        assert locations.setdefault(role, dest) == dest and slots.setdefault(role, slot) == slot
        print(f"peer {i.address:x} lea {i.op_str} -> {dest:x} {path}:{line}:{col}",
              f"{nxt.address:x} call {slot:x} -> {relative[slot]:x} {role}")
    assert len(constants) == 5 and len(slots) == 3
    for role, addr in slots.items():
        assert relative[addr] == helpers[role]
    return constants, locations, slots


def resolve(obj, sym, kind, bindings):
    constants, locations, slots = bindings
    if kind == 9:
        role, = [key for key in slots if sym.name.endswith(key)]
        return slots[role], role
    assert kind == 2
    sec = obj.get_section(sym["st_shndx"])
    at = sym["st_value"]
    if sec.name.startswith(".rodata.cst"):
        size = sec["sh_entsize"]
        value = sec.data()[at:at+size]
        assert size in (8, 16) and len(value) == size
        addr, = [a for a, b in constants.items() if b.startswith(value)]
        return addr, sym.name + "=" + value.hex()
    assert sec.name.startswith(".data.rel.ro.") and at == 0
    _, length, line, col = struct.unpack("<QQII", sec.data())
    refs = obj.get_section_by_name(".rela"+sec.name)
    ref, = refs.iter_relocations()
    assert ref["r_offset"] == 0 and ref["r_info_type"] == 1
    file_sym = obj.get_section(refs["sh_link"]).get_symbol(ref["r_info_sym"])
    pos = file_sym["st_value"] + ref["r_addend"]
    assert obj.get_section(file_sym["st_shndx"]).data()[pos:pos+length] == b"l1/src/lib.rs"
    expr, _, _, _, role = roles[line]
    source = Path("src/node115-risk-ntl-share/l1/src/lib.rs").read_text().splitlines()
    assert expr in source[line-1]
    return locations[role], f"l1/src/lib.rs:{line}:{col} {role}"


def predict(obj, start, bindings):
    section, = [s for s in obj.iter_sections()
                if s.name.startswith(".text.") and s.name.endswith("12ntl_share_l15share")]
    body = section.data()
    fields = {}
    refs = obj.get_section_by_name(".rela"+section.name)
    symbols = obj.get_section(refs["sh_link"])
    rip = {i.address+i.disp_offset for i in decode(body, 0)
           if any(o.type == cs.CS_OP_MEM and o.mem.base == X86_REG_RIP for o in i.operands)}
    for r in refs.iter_relocations():
        off, kind, add = r["r_offset"], r["r_info_type"], r["r_addend"]
        dest, label = resolve(obj, symbols.get_symbol(r["r_info_sym"]), kind, bindings)
        assert body[off:off+4] == bytes(4) and off not in fields
        fields[off] = struct.pack("<i", dest + add - (start + off))
        print(f"+{off:03x} R_X86_64_{'PC32' if kind == 2 else 'GOTPCREL'} {label}",
              f"A={add} S/G={dest:x} prediction={fields[off].hex()}")
    assert set(fields) == rip and len(fields) == 14
    return body, fields


def compare(body, fields, actual):
    # Never modify either text. Compare field predictions and untouched spans separately.
    cursor = 0
    for off, expected in sorted(fields.items()):
        assert cursor <= off and actual[cursor:off] == body[cursor:off], "text"
        assert actual[off:off+4] == expected, f"field +{off:x}"
        cursor = off + 4
    assert actual[cursor:] == body[cursor:], "text"


image = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(image).hexdigest() == DIGEST
print("node115", DIGEST)
elf = ELFFile(io.BytesIO(image))
relative = {addr: add for addr, info, add in struct.iter_unpack(
    "<QQq", elf.get_section_by_name(".rela.dyn").data()) if info == 8}
caller, length = fde(0x126bde4)
start, extent = fde(0xec33d4)
assert (caller, length, start, extent) == (0x3db8470, 1299, 0x44dcf80, 548)
helpers = {name: fde(addr)[0] for name, addr in [
    ("panic_bounds_check", 0xcc3078), ("unwrap_failed", 0xcc3008), ("quantity_alert", 0x12aa518)]}
peer = decode(read(".text", caller, length), caller)
xref, = [i for i in peer if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM
         and i.operands[0].imm == start]
print(f"xref {xref.address:x} {xref.mnemonic} {xref.op_str} caller instructions={len(peer)}")
bindings = peer_bindings(peer)
obj = build()
body, fields = predict(obj, start, bindings)
print("unplaced .text", body.hex())
assert len(body) == extent
actual = read(".text", start, extent)
ins = decode(actual, start)
for i in ins:
    if i.address-start+i.disp_offset in fields and i.disp_size:
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
raw = sum(a == b for a, b in zip(actual, body))
assert raw == 496
compare(body, fields, actual)
print(f"share instructions={len(ins)} raw={raw}/{extent} differences={extent-raw}",
      f"predicted={4*len(fields)} outside={extent-4*len(fields)} total={extent}/{extent}")
for index, reason in [(0, "text")] + [(off, f"field +{off:x}") for off in fields]:
    bad = bytearray(actual)
    bad[index] ^= 1
    try:
        compare(body, fields, bad)
    except AssertionError as error:
        assert str(error) == reason
    else:
        raise AssertionError("accepted corruption")
print("rejected 14 displacement corruptions and 1 opcode corruption after digest check")

# Deliberately misbind two real, distinct helper slots before doing the arithmetic.
pool, loc, got = bindings
wrong = dict(got, unwrap_failed=got["panic_bounds_check"],
             panic_bounds_check=got["unwrap_failed"])
try:
    import contextlib
    with contextlib.redirect_stdout(io.StringIO()):
        _, swapped = predict(obj, start, (pool, loc, wrong))
    changed = [off for off in fields if fields[off] != swapped[off]]
    assert len(changed) == 2
    compare(body, swapped, actual)
except AssertionError as error:
    assert str(error) == f"field +{changed[0]:x}"
else:
    raise AssertionError("accepted swapped helper bindings")
print("rejected swapped bounds/unwrap GOT bindings", [hex(off) for off in changed])
