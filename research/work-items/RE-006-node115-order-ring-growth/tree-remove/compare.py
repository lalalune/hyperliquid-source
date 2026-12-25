"""Audit the deletion call chain and both sibling redistribution bodies."""
from hashlib import sha256
from pathlib import Path
import json
import struct
import subprocess
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile
import book_insert_ring_115 as b

w = Path(sys.argv[1])
image = b.load_image()
print(b.SHA256, sys.version.split()[0], capstone.__version__, elftools.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def data(va, size):
    off = image.offset(va)
    return image.blob[off:off+size]


def body(start, end, calls):
    assert image.exact_fde(start) == (start, end)
    raw = data(start, end-start)
    print("FDE", hex(start), hex(end), "file", hex(image.offset(start)), sha256(raw).hexdigest())
    ops = {i.address: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in ops.values()) == len(raw)
    for i in ops.values():
        if start == 0x51d7c30 or i.address in calls:
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
    for site, dest in calls.items():
        assert ops[site].mnemonic == "call" and ops[site].operands[0].imm == dest
    return raw, ops


left, right = 0x4c93920, 0x4c9c8d0
body(0x4de02d0, 0x4de0535, {0x4de02f3: 0x51d7c30})
body(0x51d7c30, 0x51d7d79, {0x51d7cef: 0x4d366c0})
body(0x4d366c0, 0x4d36944, {0x4d367d5: 0x4d20bc0, 0x4d368bb: 0x4d20bc0})
body(0x4d20bc0, 0x4d21388, {0x4d20da9: left, 0x4d20dd9: right,
                            0x4d21332: left, 0x4d2134c: right})
obj = ELFFile(open(w/"1.o", "rb"))
symbols = obj.get_section_by_name(".symtab")
dynamic = {l.split()[0]: l.strip() for l in subprocess.check_output(
    ["readelf", "-Wr", "artifacts/node/115/hl-node"], text=True).splitlines()
    if l.startswith("00000000064")}


def target_reloc(va, suffix):
    line = dynamic[f"{va:016x}"]
    print(line)
    assert line.endswith(suffix)


def referred(rel):
    sym = symbols.get_symbol(rel["r_info_sym"])
    assert sym["st_value"] == 0
    return obj.get_section(sym["st_shndx"])


def compare(name, start, end, destinations):
    raw, ops = body(start, end, {})
    fn, = [s for s in symbols.iter_symbols() if name in s.name and s["st_info"]["type"] == "STT_FUNC"]
    section = obj.get_section(fn["st_shndx"])
    src = section.data()
    assert fn["st_value"] == 0 and fn["st_size"] == len(src) == len(raw)
    (w/name).write_bytes(src)
    print(fn.name, "compiled", src.hex(), "target", raw.hex())
    rels = list(obj.get_section_by_name(".rela"+section.name).iter_relocations())
    slots = [r["r_offset"] for r in rels]
    assert slots == [i.address-start+i.disp_offset for i in ops.values()
                     if "rip" in i.op_str and i.disp_size == 4]
    linked = bytearray(src)
    for rel, dest in zip(rels, destinations, strict=True):
        at = rel["r_offset"]
        kind = rel["r_info_type"]
        sym = symbols.get_symbol(rel["r_info_sym"])
        print(hex(at), kind, sym.name or referred(rel).name, rel["r_addend"], hex(dest))
        assert rel["r_addend"] == -4 and src[at:at+4] == bytes(4)
        if kind == 9:
            label, suffix = {
                0x64df508: ("memcpy", "memcpy@GLIBC_2.14 + 0"),
                0x64df568: ("memmove", "memmove@GLIBC_2.2.5 + 0"),
                0x64df730: ("5panic", "1680e60"),
            }[dest]
            assert sym.name.endswith(label)
            target_reloc(dest, suffix)
        else:
            assert kind == 2
            sec = referred(rel)
            payload = sec.data()
            if sec.name.startswith(".data.rel.ro"):
                pointer, = obj.get_section_by_name(".rela"+sec.name).iter_relocations()
                assert (pointer["r_offset"], pointer["r_info_type"]) == (0, 1)
                target_reloc(dest, "4344f8")
                offset = pointer["r_addend"]
                assert struct.unpack_from("<Q", payload, 8)[0] == 91
                path = referred(pointer).data()[offset:offset+91]
                assert len(path) == 91
                assert path == data(0x4344f8, len(path))
                assert len(payload) == 24 and payload[8:] == data(dest+8, 16)
                print(path, payload.hex())
            else:
                assert sec.name.startswith(".rodata") and payload == data(dest, len(payload))
                print(payload)
        struct.pack_into("<i", linked, at, dest-start-at-4)
    assert linked == raw
    for at in [0]+slots:
        bad = linked.copy()
        bad[at] ^= 1
        assert bad != raw
    print(json.dumps(dict(start=start, end=end, target=sha256(raw).hexdigest(),
                          source=sha256(src).hexdigest(), offsets=slots,
                          raw_equal=sum(a == c for a, c in zip(src, raw)),
                          relocated_equal=len(raw), controls=1+len(slots))))


move, copy, panic = 0x64df568, 0x64df508, 0x64df730
compare("bulk_steal_left", left, 0x4c93c18, [
    move, move, copy, copy, move, copy, 0x913496, 0x649a5e8, panic,
    0x9134e5, 0x649a5b8, panic, 0x913518, 0x649a5d0, panic, 0x913439, 0x649a540, panic])
compare("bulk_steal_right", right, 0x4c9cc2f, [
    copy, move, copy, move, 0x913496, 0x649a630, panic,
    0x91353f, 0x649a600, panic, 0x913571, 0x649a618, panic])
for part in ("ring4tree6remove", "remove_leaf_kv"):
    sym, = [s for s in symbols.iter_symbols() if part in s.name and s["st_info"]["type"] == "STT_FUNC"]
    print("unmatched", sym.name, sym["st_size"], sha256(obj.get_section(sym["st_shndx"]).data()).hexdigest())
