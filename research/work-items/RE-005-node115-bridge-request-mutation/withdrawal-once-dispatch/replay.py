"""RE-005 #3917. Static comparison of the bridge probe's actual Once call."""
from pathlib import Path
import hashlib
import struct
import subprocess
import sys
import tempfile

import elftools
from elftools.elf.elffile import ELFFile

here = Path(__file__).resolve().parent
root = here.parents[3]
sys.path.insert(0, str(root / "research/work-items/RE-011-node115-bridge-identity-batch-1"))
import verify as batch

if not __debug__:
    raise RuntimeError("assertions required")

wrapper, fde = batch.target()
print("RE-005 #3917 #115", batch.SHA, sys.version.split()[0], elftools.__version__)
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
target = ELFFile(open(root / "artifacts/node/115/hl-node", "rb"))
slots = {r["r_offset"]: r["r_addend"] for r in target.get_section_by_name(".rela.dyn").iter_relocations()
         if r["r_info_type"] == 8}


def read(va, n):
    off, = target.address_offsets(va, n)
    target.stream.seek(off)
    return target.stream.read(n)


def check(obj, fault=None):
    def data(i):
        return obj.get_section(i).data()

    def refs(i):
        sec = obj.get_section_by_name(".rela" + obj.get_section(i).name)
        syms = obj.get_section(sec["sh_link"])
        return {r["r_offset"]: (r["r_info_type"], r["r_addend"],
                                syms.get_symbol(r["r_info_sym"])) for r in sec.iter_relocations()}

    def report(*args):
        if fault is None:
            print(*args)

    def edge(i, offset, kind, add):
        typ, a, sym = refs(i)[offset]
        assert (typ, a, sym["st_value"]) == (kind, add, 0)
        return sym

    def record(i, va):
        b = data(i)
        report(hex(va), b.hex())
        assert b == read(va, len(b))
        assert set(refs(i)) == {a-va for a in slots if va <= a < va+len(b)}

    def location(i, va):
        record(i, va)
        path = data(edge(i, 0, 1, 0)["st_shndx"])[:76]
        assert len(data(i)) == 24 and slots[va] == 0x44e31f
        assert path == read(slots[va], 76)
        report(hex(slots[va]), path.decode())

    w = obj.get_section_index(".text.withdraw")
    table = edge(w, 0x158, 2, -4)["st_shndx"]
    cell = edge(w, 0x13d, 2, -4)["st_shndx"]
    for off in (0x7d, 0x151):
        assert edge(w, off, 2, 20)["st_shndx"] == cell
    record(cell, 0x64f01c0)
    assert len(data(cell)) == 32 and slots[0x64f01c0] == 0x1568de0
    init = edge(cell, 0, 1, 0)["st_shndx"]
    assert edge(init, 2, 9, -4).name == "mode"
    location(edge(w, 0x15f, 2, -4)["st_shndx"], 0x63fe278)
    record(table, 0x63fe250)
    assert len(data(table)) == 40
    assert edge(w, 0x16f, 9, -4).name.endswith("4Once4call")
    assert slots[0x64df9f0] == 0x5c87d50
    for va, raw in [(0x5c87d61, "48894db0488955b8"), (0x5c87e3c, "488b7db8488b45b0ff5020")]:
        got = read(va, len(raw)//2)
        report(hex(va), got.hex())
        if fault == "dispatch" and va == 0x5c87e3c:
            got = got[:-1] + b"\x18"
        assert got.hex() == raw
    for off, role, va in [(24, "vtable.shim", 0x1568980), (32, "call_once_force", 0x155fd80)]:
        i = edge(table, off, 1, 0)["st_shndx"]
        assert role in obj.get_section(i).name and slots[0x63fe250+off] == va
        location(edge(i, 62, 2, -4)["st_shndx"], 0x63fe330)
        body = bytearray(data(i))
        assert len(body) == 78 and set(refs(i)) == {62, 68, 74}
        report(role, hex(va), "object", body.hex(), "target", read(va, 78).hex())
        if fault == "poison-test":
            body[26] ^= 1
        for pos, dest in [(62, 0x63fe330), (68, 0x64df830), (74, 0x64dffd0)]:
            if pos != 62:
                sym = edge(i, pos, 9, -4).name
                assert sym.endswith({68: "option13unwrap_failed", 74: "lazy_lock14panic_poisoned"}[pos])
                assert slots[dest] == {68: 0x1680c10, 74: 0x5c9d1a0}[pos]
                report(pos, sym, hex(dest), hex(slots[dest]))
            if fault == "slot" and pos == 74:
                dest = 0x64df830
            struct.pack_into("<i", body, pos, dest-4-(va+pos))
        assert body == read(va, 78)


with tempfile.TemporaryDirectory(dir=root / "work") as tmp:
    for name in ("first", "second"):
        path = Path(tmp) / name
        body, rows = batch.build(path, wrapper)
        batch.check_destinations(wrapper, rows)
        assert batch.compare(body, wrapper, rows)["relocation_qualified"]
        obj = ELFFile(open(path / "probe.o", "rb"))
        check(obj)
        for fault in ("dispatch", "poison-test", "slot"):
            try:
                check(obj, fault)
            except AssertionError:
                print(name, "rejected", fault)
            else:
                raise ValueError(fault)
        print(name, "withdraw", hashlib.sha256(body).hexdigest(), "callbacks placed 156/156")
