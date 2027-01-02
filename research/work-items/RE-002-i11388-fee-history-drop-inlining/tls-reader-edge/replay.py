"""MIT. Static RE-002 #11388 fee-history reader call closure."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import struct
import subprocess

from elftools.elf.elffile import ELFFile

assert __debug__
here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()) as log:
    tip = runpy.run_path(str(here.parent / "stored-tip-return/replay.py"))
print(log.getvalue().splitlines()[0])
p = tip["p"]
read, show, reject = (p[k] for k in ("read", "show", "reject"))
w = tip["wrapper"]
show(w, 0x2a21c84, 0x2a21d37)
slots = {0x64e09a8: 0x5c9d1c0, 0x64e1838: 0x5ca9930, 0x64df6b8: 0x1680e80,
         0x64e1f30: 0x5c826c0, 0x64ec5d8: 0x5c78380, 0x6443cf0: 0x438966}
seen = {}
for va, info, value in struct.iter_unpack("<QQq", p["elf"].get_section_by_name(".rela.dyn").data()):
    if va in slots:
        print("RELA", hex(va), info, hex(value))
        assert info == 8 and va not in seen
        seen[va] = value


def edge(slot, dest):
    assert seen[slot] == dest


assert seen == slots
call = w[0x2a21d1f]
assert call.bytes[:2] == b"\xff\x15"
edge(call.address+call.size+call.disp, 0x5c9d1c0)
assert w[0x2a21d18].disp+call.address == 0x6443cf0
loc = read(0x6443cf0, 24)
assert struct.unpack("<QQII", loc) == (0, 79, 479, 25)
path = read(seen[0x6443cf0], 79)
assert path.endswith(b"/library/std/src/thread/local.rs")
print(loc.hex(), path)
print(subprocess.check_output(["rustc", "-Vv"], text=True).strip())
root = Path(subprocess.check_output(["rustc", "--print", "target-libdir"], text=True).strip())
objects = {}
for lib in ("std", "core"):
    archive, = sorted(root.glob(f"lib{lib}-*.rlib"))
    member, = [x for x in subprocess.check_output(["ar", "t", archive], text=True).splitlines()
               if x.endswith(".o")]
    raw = subprocess.check_output(["ar", "p", archive, member])
    print(member, hashlib.sha256(raw).hexdigest())
    objects[lib] = ELFFile(io.BytesIO(raw))


def compare(va, fde, lib, suffix, refs):
    obj = objects[lib]
    sym, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
            if s.name.endswith(suffix) and s["st_size"]]
    section = obj.get_section(sym["st_shndx"])
    source = section.data()
    assert sym["st_value"] == 0 and sym["st_size"] == len(source)
    header = read(fde, 17)
    _, cie, delta, n, aug = struct.unpack("<IIiIB", header)
    assert fde+4-cie == 0xca6ed8 and fde+8+delta == va and aug == 0
    target = read(va, n)
    print(hex(fde), header.hex(), sym.name, len(source), n, source.hex())
    body = {i.address: i for i in p["decoder"].disasm(target, va)}
    show(body)
    assert sum(i.size for i in body.values()) == n
    if refs is None:
        assert (len(source), n) == (50, 25)
        assert read(0x94a30c, 11) == b"AccessError"
        assert body[va+11].disp+va+18 == 0x94a30c
        print("extent mismatch, target string AccessError")
        return
    assert len(source) == n and source != target
    reloc = obj.get_section_by_name(".rela"+section.name)
    assert reloc.num_relocations() == len(refs)
    placed = bytearray(source)
    for r, (at, address, name) in zip(reloc.iter_relocations(), refs):
        symbol = obj.get_section(reloc["sh_link"]).get_symbol(r["r_info_sym"])
        kind = r["r_info_type"]
        print(hex(at), kind, symbol.name, r["r_addend"], hex(address))
        assert r["r_offset"] == at and r["r_addend"] == -4
        if name:
            assert kind == 9 and name in symbol.name and address in seen
        else:
            assert kind == 2
            data = obj.get_section(symbol["st_shndx"]).data()
            pos = symbol["st_value"]
            msg = data[pos:pos+75]
            assert len(msg) == 75 and msg == read(address, 75)
            print(msg)
        struct.pack_into("<i", placed, at, address-4-va-at)
    print("placed", placed.hex())
    assert placed == target
    reject("altered displacement", equal, placed[:-1]+bytes([placed[-1]^1]), target)
    assert list(body.values())[-1].mnemonic == "call"
    assert all(i.mnemonic in ("push", "mov", "movups", "lea", "sub") for i in list(body.values())[:-1])
    assert read(va+n, 1) == b"\xcc"
    print(hex(va+n), "cc int3 outside FDE")


def equal(x, y):
    assert x == y


compare(0x5c9d1c0, 0xfe271c, "std", "18panic_access_error",
        [(22, 0x64e1838, "11AccessError"), (33, 0x4461f0, None), (43, 0x64df6b8, "9panic_fmt")])
compare(0x1680e80, 0xcc3104, "core", "9panicking9panic_fmt", [(40, 0x64e1f30, "17rust_begin_unwind")])
compare(0x5c826c0, 0xfe1888, "std", "17rust_begin_unwind", [(25, 0x64ec5d8, "rust_end_short_backtrace")])
compare(0x5ca9930, 0xfe3294, "std", "11AccessErrorNtNtCsgEmfK2I1SDS_4core3fmt5Debug3fmt", None)
reject("reader instead of panic", edge, 0x64e09a8, 0x2a3eb60)
edges = tip["w"]
trace = tip["trace"]
assert edges[0x2a21d25] == {call.address, 0x2a21ccd}
reject("unpruned RDI", trace, w, edges, 0x2a21d2d, "rdi", 0x2a21c8b)
edges[0x2a21d25].remove(call.address)
trace(w, edges, 0x2a21d2d, "rdi", 0x2a21c8b)
trace(w, edges, 0x2a21c8b, "r13", 0x2a21c84)
trace(w, edges, 0x2a22463, "rdi", 0x2a22460)
print("normal reader base = [entry RSI + 0x3d8] + 16")
