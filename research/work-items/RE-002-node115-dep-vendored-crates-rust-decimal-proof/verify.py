"""Static #115 Decimal Display -> slice repeat link check. Run from repo root."""
import hashlib
import io
import json
import re
import struct
import sys
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("requires assertions")

def sha(data):
    return hashlib.sha256(data).hexdigest()


def one(seq):
    value, = seq
    return value


def unpack(fmt, data, offset=0):
    return struct.unpack_from("<" + fmt, data, offset)


def unique(data, needle):
    assert data.count(needle) == 1, needle
    return data.index(needle)


node = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(node) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha(node))
items = Path("research/work-items")
inventory = json.loads((items/"RE-002-node115-vendor-inventory/inventory.json").read_text())
provenance = json.loads((items/"RE-002-build-provenance/provenance-115.json").read_text())
assert inventory["target"]["sha256"] == provenance["sha256"] == sha(node)
vendor = one(v for v in inventory["vendored"] if v["directory"] == "rust_decimal")
assert vendor["version_in_path"] is None
assert any(f["key"] == "crate.z_vendor_dir" and
           f["value"] == {"dir": "rust_decimal", "version_in_path": None}
           for f in provenance["facts"])
files = sorted(set(x.decode() for x in re.findall(rb"z_vendor/rust_decimal/(src/[a-z_/]+\.rs)", node)))
assert files == sorted(vendor["source_files"]) and len(files) == 9
print("unversioned paths", files)
lock = items/"RE-002-i11389-p20-decimal-display/harness/Cargo.lock"
assert sha(lock.read_bytes()) == "9058e05ec960f0fda208f0938ce874d2c4aa355b63f22554f9d531077c9a62ac"
elf = ELFFile(io.BytesIO(node))
text = elf.get_section_by_name(".text")
ro = elf.get_section_by_name(".rodata")
assert ro["sh_addr"] == ro["sh_offset"]


def body(addr, size):
    off = addr - text["sh_addr"]
    assert 0 <= off <= text["sh_size"] - size
    pos = text["sh_offset"] + off
    return node[pos:pos+size]


registry = {}
for shard in ("p20-decimal-display", "native-libraries-02", "rust-alloc-01",
              "rust-alloc-02", "rust-core-01"):
    for row in json.loads(Path(f"research/byte-windows/dep-{shard}.json").read_text())["windows"]:
        registry[row["start"]] = row


def peer(addr, name):
    r = registry[addr]
    assert name in r["label"]
    assert sha(body(addr, r["end"] - addr)) == r["target_body_sha256"]
    print("peer", hex(addr), r["id"])
    return addr


def objects(n):
    files = sorted((Path(sys.argv[1])/str(n)).glob("*.o"))
    assert files
    return [ELFFile(io.BytesIO(f.read_bytes())) for f in files]


def definition(objs, part):
    obj, sym = one((o, s) for o in objs for s in o.get_section_by_name(".symtab").iter_symbols()
                   if part in s.name and s["st_info"]["type"] == "STT_FUNC"
                   and isinstance(s["st_shndx"], int))
    section = obj.get_section(sym["st_shndx"])
    data = section.data()
    assert sym["st_value"] == 0 and len(data) == sym["st_size"]
    rels = []
    for r in obj.get_section_by_name(".rela"+section.name).iter_relocations():
        dest = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        name = dest.name or obj.get_section(dest["st_shndx"]).name
        assert r["r_addend"] == -4 and r["r_info_type"] in (2, 4, 9)
        rels.append((r["r_offset"], r["r_info_type"], name, dest))
    return obj, sym.name, data, rels


def outside(data, actual, rels):
    fields = {i for off, *_ in rels for i in range(off, off+4)}
    assert len(fields) == 4*len(rels) and len(data) == len(actual)
    return [i for i, (a, b) in enumerate(zip(data, actual)) if a != b and i not in fields]


display = 0x5c449c0
repeat = 0x5c461a0
for n in (16, 2):
    _, _, data, rels = definition(objects(n), "6repeat17")
    print("control cgu", n, len(data), sha(data))
    print("control object", data.hex())
    print("control RELA (offset, type, symbol), A=-4", [r[:3] for r in rels])
    if n == 16:
        assert len(data) == 411
    else:
        dif = outside(data, body(repeat, 400), rels)
        print("equal-length nonfield differences", dif)
        assert len(dif) == 15

objs = objects(6)
fmt = definition(objs, "Decimal$u20$as$u20$core..fmt..Display")
rep = definition(objs, "6repeat17")
assert len(rep[2]) == 400 and len(rep[3]) == 12
assert len(fmt[2]) == 383 and len(fmt[3]) == 10
assert sha(fmt[2]) == registry[display]["source"]["body_sha256"]
# Locate the callee without using the wrapper's displacement.
prefix = rep[2][:rep[3][0][0]]
hits = [text["sh_addr"]+m.start() for m in re.finditer(re.escape(prefix), text.data())]
fits = [a for a in hits if not outside(rep[2], body(a, 400), rep[3])]
print("repeat prefix hits", len(hits), "complete nonfield fits", list(map(hex, fits)))
assert fits == [repeat]
direct = {rep[1]: repeat}
for part, addr, label in (("15to_str_internal17", 0x5c43040, "to_str_internal"),
                          ("join_generic_copy17", 0x5c45d60, "join_generic_copy"),
                          ("do_reserve_and_handle17", 0x5c45ca0, "do_reserve_and_handle")):
    _, name, data, rels = definition(objs, part)
    direct[name] = peer(addr, label)
    assert len(data) == registry[addr]["end"] - addr
    assert not outside(data, body(addr, len(data)), rels)
    print("peer object", name, len(data), sha(data), len(rels))
    print("peer hex", data.hex())
    print("peer RELA (offset, type, symbol), A=-4", [r[:3] for r in rels])

got = {}
dynamic = list(struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()))
for name, addr in (("_rjem_malloc", 0x6355830), ("_rjem_sdallocx", 0x635de30),
                   ("12handle_error", 0x141e264), ("13expect_failed", 0x1680bd0),
                   ("12pad_integral", 0x167e9d0)):
    peer(addr, name)
    symbol = one({s for model in (fmt, rep) for _, t, s, _ in model[3]
                  if t == 9 and s.endswith(name)})
    assert symbol in registry[addr]["label"]
    got[symbol] = one(p for p, info, a in dynamic if info == 8 and a == addr)
dynsym = elf.get_section_by_name(".dynsym")
got["memcpy"] = one(p for p, info, a in dynamic if info & 0xffffffff == 6
                    and dynsym.get_symbol(info >> 32).name == "memcpy" and a == 0)
plt = elf.get_section_by_name(".plt")
slot = one(r["r_offset"] for r in elf.get_section_by_name(".rela.plt").iter_relocations()
           if r["r_info_type"] == 7 and dynsym.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume")
direct["_Unwind_Resume"] = one(plt["sh_addr"]+m.start() for m in re.finditer(b"\xff\x25", plt.data())
                               if plt["sh_addr"]+m.end()+4+unpack("i", plt.data(), m.end())[0] == slot)


def data_target(obj, sym):
    sec = obj.get_section(sym["st_shndx"])
    literal = sec.data()[sym["st_value"]:]
    if literal == b"0":
        anchor = b"Invalid decimal: empty"
    elif literal == b"capacity overflow":
        anchor = b"Internal error: divide by zero"
    else:
        length, line, col = unpack("QII", literal, 8)
        assert len(literal) == 24 and (line, col) == (523, 50)
        r = one(obj.get_section_by_name(".rela"+sec.name).iter_relocations())
        assert (r["r_offset"], r["r_info_type"], r["r_addend"]) == (0, 1, 0)
        path = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        start = path["st_value"]
        value = obj.get_section(path["st_shndx"]).data()[start:start+length]
        suffix = b"/library/alloc/src/slice.rs"
        assert value.endswith(suffix)
        link = elf.get_section_by_name(".data.rel.ro")
        shift = link["sh_addr"] - link["sh_offset"]
        target_path = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860" + suffix
        path_addr = ro["sh_addr"] + unique(ro.data(), target_path)
        record = struct.pack("<QII", len(target_path), line, col)
        loc = one(va for va, info, a in dynamic if info == 8 and a == path_addr and
                  node[va-shift+8:va-shift+24] == record)
        print("Location alloc/src/slice.rs", line, col)
        return loc
    return ro["sh_addr"] + unique(ro.data(), anchor+literal) + len(anchor)


def uleb(pos):
    value = 0
    for shift in range(0, 35, 7):
        x = node[pos]
        pos += 1
        value |= (x & 127) << shift
        if x < 128:
            return value, pos
    raise ValueError("invalid ULEB")


def unwind(addr, size, fde, insns):
    # Both entries use the same zPLR CIE with PC-relative signed dwords.
    frame = elf.get_section_by_name(".eh_frame")
    assert frame["sh_addr"] == frame["sh_offset"] <= fde < frame["sh_addr"]+frame["sh_size"]
    length, back, delta, extent, aug, landing = unpack("IIiIBi", node, fde)
    cie = fde + 4 - back
    assert node[cie+8:cie+13] == b"\x01zPLR" and node[cie+23:cie+25] == b"\x1b\x1b"
    assert length >= 17 and (fde+8+delta, extent, aug) == (addr, size, 4)
    lsda = fde + 17 + landing
    assert node[lsda:lsda+3] == bytes.fromhex("ffff01")
    count, pos = uleb(lsda+3)
    end = pos+count
    entries = []
    while pos < end:
        start, pos = uleb(pos)
        span, pos = uleb(pos)
        pad, pos = uleb(pos)
        action, pos = uleb(pos)
        assert action == 0 and addr+start in insns and addr+pad in insns
        assert start+span == size or addr+start+span in insns
        entries.append((start, span, pad))
    assert pos == end and any(p for _, _, p in entries)
    print("fde", hex(fde), "lsda", hex(lsda), "start/span/cleanup", entries)


def compare(model, addr, fde):
    obj, symbol, data, rels = model
    print(symbol, hex(addr), len(data), sha(data))
    print("object", data.hex())
    expected = {}
    for off, kind, name, dest in rels:
        if kind == 2:
            va = data_target(obj, dest)
        else:
            va = (direct if kind == 4 else got)[name]
        assert data[off:off+4] == bytes(4)
        expected[off] = va - 4 - (addr+off)
        print("+%03x type=%d A=-4 %s S=%#x disp=%s" %
              (off, kind, name, va, struct.pack("<i", expected[off]).hex()))

    def check(raw):
        assert not outside(data, raw, rels)
        for off, disp in expected.items():
            assert unpack("i", raw, off)[0] == disp, off

    actual = body(addr, len(data))
    check(actual)
    dif = [i for i, (x, y) in enumerate(zip(data, actual)) if x != y]
    print("target", sha(actual), "raw equal", len(data)-len(dif), "diff offsets", dif)
    print("nonfield equal", len(data)-4*len(rels), "predicted fields", len(expected))
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    insns = {i.address: i for i in md.disasm(actual, addr)}
    assert sum(i.size for i in insns.values()) == len(data)
    jumps = []
    for va, i in insns.items():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in insns
            jumps.append((va-addr, i.operands[0].imm-addr))
    for off in expected:
        i = one(i for i in insns.values() if i.address+i.size == addr+off+4)
        assert i.mnemonic in ("call", "lea", "mov")
    print("internal branches", jumps)
    unwind(addr, len(data), fde, insns)
    for off in [0, *expected]:
        changed = bytearray(actual)
        changed[off] ^= 1
        try:
            check(changed)
        except AssertionError:
            continue
        raise AssertionError(f"accepted mutation at {off}")
    print("rejected opcode + all displacement bit flips", 1+len(expected))


compare(rep, repeat, 0x13ca60c)
compare(fmt, display, 0x13ca560)
