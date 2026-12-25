"""Static peer placement check. Run from repository root."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("requires assertions")
BASE = 0x44831A0
PEER = 0x4483500
CALLER = 0x4473D10
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
root = Path.cwd()
target = root / "artifacts/node/115/hl-node"
assert hashlib.sha256(target.read_bytes()).hexdigest() == DIGEST
print("node115", DIGEST, "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(target.open("rb"))
assert elf["e_machine"] == "EM_X86_64"
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
relative = {a: v for a, typ, v in struct.iter_unpack(
    "<QQq", elf.get_section_by_name(".rela.dyn").data()) if typ == 8}


def read(a, n):
    elf.stream.seek(next(elf.address_offsets(a, n)))
    return elf.stream.read(n)


def u32(b, offset=0):
    return struct.unpack_from("<I", b, offset)[0]


def frame(a):
    n = u32(read(a, 4)) + 4
    assert 16 <= n <= 512
    raw = read(a, n)
    cie, disp, size = struct.unpack_from("<IiI", raw, 4)
    return raw, a + 4 - cie, a + 8 + disp, size


def decode(a, body):
    ins = {i.address: i for i in decoder.disasm(body, a)}
    assert sum(i.size for i in ins.values()) == len(body)
    return ins


def show(i):
    print(f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def reference(i):
    show(i)
    op = i.operands[-1]
    if op.type == cs.CS_OP_IMM:
        assert i.mnemonic == "call"
        return op.imm
    assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    assert i.mnemonic in ("lea", "call")
    return i.address + i.size + op.mem.disp


# Read the adjacent unwind entries first. Derive the candidate record start
# from the preceding entry and the shared CIE from the following entry.
prior, _, prev, size = frame(0xEBC88C)
fa = 0xEBC88C + len(prior)
assert prev == 0x4483120 and (prev + size + 15) & ~15 == BASE
peer_frame, cie, start, length = frame(0xEBC8F8)
assert (start, length) == (PEER, 864)
peer = decode(start, read(start, length))
_, _, start, length = frame(0x12A5080)
assert (start, length) == (CALLER, 13269)
caller = decode(start, read(start, length))
assert reference(caller[0x4476471]) == BASE
places = {key: reference(peer[address]) for key, address in [
    ("get_mut", 0x4483519), ("hash", 0x4483564), ("get_index_of", 0x4483574),
    ("impl_ntl.rs", 0x448376C), ("impl_sz.rs", 0x44837D2),
    ("map.rs", 0x448384A), ("quantity_alert", 0x4483778),
    ("panic_bounds_check", 0x448385A)]}
places["mod.rs"] = reference(caller[0x447569F])
assert reference(caller[0x44756A6]) == places["quantity_alert"]
assert reference(peer[0x4483821]) == places["quantity_alert"]
for name, fde, extent in [
        ("get_mut", 0xEFA068, 205), ("hash", 0xEF9FA4, 371),
        ("get_index_of", 0xE6E5EC, 244), ("quantity_alert", 0x12AA518, 369),
        ("panic_bounds_check", 0xCC3078, 61)]:
    _, _, entry, n = frame(fde)
    address = places[name]
    if name in ("quantity_alert", "panic_bounds_check"):
        assert [a for a, v in relative.items() if v == entry] == [address]
        address = relative[address]
    assert (address, n) == (entry, extent)
    print(f"{name} FDE {fde:#x} -> {entry:#x}+{n} sha256", hashlib.sha256(read(entry, n)).hexdigest())


def location(name, ptr, length, line, col):
    path = read(ptr, length)
    if name == "map.rs":
        assert path.endswith(b"/indexmap/src/map.rs")
    else:
        assert path == ("l1/src/qtys/" + name).encode()
    assert (line, col) == {"impl_ntl.rs": (26, 1), "impl_sz.rs": (9, 1),
                           "mod.rs": (833, 1), "map.rs": (820, 30)}[name]


for key in ("map.rs", "impl_ntl.rs", "mod.rs", "impl_sz.rs"):
    a = places[key]
    meta = read(a+8, 16)
    location(key, relative[a], *struct.unpack("<QII", meta))
    copies = sum(v == relative[a] and read(k+8, 16) == meta for k, v in relative.items())
    print(f"{key} peer={a:#x} RELATIVE={relative[a]:#x} metadata={meta.hex()} same_pointer_records={copies}")


def check_object(obj):
    symtab = obj.get_section_by_name(".symtab")

    def symbol(r):
        return symtab.get_symbol(r["r_info_sym"])

    def section(r):
        return obj.get_section(symbol(r)["st_shndx"])

    def source_site(s):
        pointer, = obj.get_section_by_name(".rela" + s.name).iter_relocations()
        assert pointer["r_info_type"] == 1 and pointer["r_offset"] == 0
        length, line, col = struct.unpack("<QII", s.data()[8:])
        pos = pointer["r_addend"] + symbol(pointer)["st_value"]
        path = section(pointer).data()[pos:pos+length]
        name = path.split(b"/")[-1].decode()
        if name == "map.rs":
            assert path.endswith(b"/indexmap-2.10.0/src/map.rs")
        else:
            assert path == ("l1/src/qtys/" + name).encode()
        print(f"object {name}:{line}:{col} R_X86_64_64 path metadata")
        assert (line, col) == {"impl_ntl.rs": (26, 1), "impl_sz.rs": (9, 1),
                               "mod.rs": (77, 1), "map.rs": (820, 30)}[name]
        return name

    text, = [s for s in obj.iter_sections() if s.name.startswith(".text.") and "15update_leverage17" in s.name]
    body = text.data()
    print("object update_leverage", body.hex())
    assert len(body) == 851
    fields = {}
    for r in obj.get_section_by_name(".rela" + text.name).iter_relocations():
        off, typ, add = r["r_offset"], r["r_info_type"], r["r_addend"]
        assert add == -4 and symbol(r)["st_value"] == 0
        if typ == 2:
            key = source_site(section(r))
        elif typ == 4:
            helper = section(r)
            key, = [k for k in ("get_mut", "hash", "get_index_of") if k+"17h" in helper.name]
            print("object helper", key, "extent", helper["sh_size"])
        else:
            assert typ == 9
            key, = [k for k in ("quantity_alert", "panic_bounds_check") if k in symbol(r).name]
        value = places[key] + add - (BASE + off)
        fields[off] = struct.pack("<i", value)
        print(f"+{off:#x} type={typ} {key} S={places[key]:#x} A={add} predicted={value:+#x}")
    assert len(fields) == 13
    expected = {off+j: b for off, data in fields.items() for j, b in enumerate(data)}
    assert len(expected) == 52 and all(body[j] == 0 for j in expected)

    def matches(candidate):
        return len(candidate) == len(body) and all(
            byte == expected.get(j, body[j]) for j, byte in enumerate(candidate))

    actual = read(BASE, len(body))
    assert matches(actual)
    diff = [j for j, (x, y) in enumerate(zip(body, actual)) if x != y]
    assert len(diff) == 46
    print("raw text difference offsets", *map(hex, diff))
    ins = decode(BASE, actual)
    boundaries = set()
    branches = 0
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].imm in ins
            branches += 1
        if i.mnemonic in ("lea", "call") and (i.mnemonic == "call" or "rip" in i.op_str):
            show(i)
            boundaries.add(i.address + i.size - 4 - BASE)
    assert boundaries == set(fields)
    for addr in (0x4483319, 0x4483387, 0x448338F, 0x4483409, 0x4483415):
        show(ins[addr])
    print("instructions", len(ins), "internal branches", branches,
          "raw differences", sum(x != y for x, y in zip(body, actual)),
          "fixed 799/799 predicted 52/52")
    eh = obj.get_section_by_name(".eh_frame").data()
    rel, = [r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()
            if section(r).name == text.name]
    assert (rel["r_info_type"], rel["r_addend"], symbol(rel)["st_value"]) == (2, 0, 0)
    pos = rel["r_offset"] - 8
    raw = eh[pos:pos + u32(eh, pos) + 4]
    assert len(raw) == 76 and fa + len(raw) == 0xEBC8F8
    assert pos + 4 == u32(raw, 4) and raw[8:12] == bytes(4)
    assert eh[:24] == read(cie, 24) and u32(eh) == 20
    print("CIE", eh[:24].hex(), "object FDE", raw.hex())
    print(f"FDE +8 R_X86_64_PC32 update_leverage +0 at {fa:#x} shared CIE {cie:#x}")
    actual_frame, _, _, _ = frame(fa)
    links = struct.pack("<Ii", fa + 4 - cie, BASE - (fa + 8))

    def unwind_ok(data):
        return data[:4] == raw[:4] and data[4:12] == links and data[12:] == raw[12:]

    assert unwind_ok(actual_frame)
    assert sum(x != y for x, y in zip(raw, actual_frame)) == 7
    print("target FDE", actual_frame.hex(), "raw differences",
          sum(x != y for x, y in zip(raw, actual_frame)), "predicted 76/76")

    def corruptions(data, check):
        for j in range(len(data)):
            bad = bytearray(data)
            bad[j] ^= 1
            assert not check(bad)

    corruptions(actual, matches)
    corruptions(actual_frame, unwind_ok)
    # A genuine duplicate record has the right file and line but the wrong placement.
    k = places["impl_ntl.rs"]
    other = next(a for a, v in relative.items() if v == relative[k] and a != k
                 and read(a+8, 16) == read(k+8, 16))
    off, = [j for j, v in fields.items() if BASE+j+4+struct.unpack("<i", v)[0] == k]
    wrong = struct.pack("<i", other - (BASE + off + 4))
    assert wrong != fields[off] and wrong != actual[off:off+4]
    print(f"rejected 851 text + 76 unwind byte corruptions; alternate {other:#x} predicts {wrong.hex()} != {fields[off].hex()}")


with tempfile.TemporaryDirectory(dir=root / "work") as temp:
    env = dict(os.environ, CARGO_TARGET_DIR=temp, CARGO_BUILD_JOBS="2")
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    subprocess.run(["cargo", "+1.95.0", "rustc", "-q", "--release", "--locked",
                    "--offline", "-p", "leverage_update_l1", "--", "--emit=obj"],
                   cwd=root / "src/node115-risk-leverage-update", env=env, check=True)
    path, = Path(temp).glob("release/deps/leverage_update_l1*.o")
    with path.open("rb") as stream:
        check_object(ELFFile(stream))
