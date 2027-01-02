"""RE-001 #11362. Direct Vec field and its L4 caller."""
import contextlib
import io
import runpy
import re
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

prior = Path(__file__).resolve().parents[1] / "cloid-field-keys"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    evidence = runpy.run_path(str(prior / "replay.py"))
if not (log.getvalue() == (prior / "edges.log").read_text()):
    raise AssertionError()
image, frames, windows, sha = (evidence[k] for k in ("image", "frames", "windows", "sha"))
print("node115", sha(image), "caller/formatter replay OK", sha(log.getvalue().encode()))
start = 0x260ee30
ins = evidence["body"](start, 185)
target = b"".join(i.bytes for i in ins)
print("target", target.hex())


def compiled(directory):
    paths = Path(directory).glob("target/x86_64-unknown-linux-gnu/release/deps/alt*.alt*rcgu.o")
    objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in paths]
    (obj, sym), = [(o, s) for o in objects for s in o.get_section_by_name(".symtab").iter_symbols()
                   if "7dynamic17" in s.name and s["st_info"]["type"] == "STT_FUNC" and s["st_size"]]
    section = obj.get_section(sym["st_shndx"])
    if not (sym["st_value"] == 0 and sym["st_size"] == section.data_size == len(target)):
        raise AssertionError()
    return obj, section


obj, section = compiled(sys.argv[1])
raw = section.data()
print("object", sha(raw), raw.hex())
refs = obj.get_section_by_name(".rela" + section.name)
symbols = obj.get_section(refs["sh_link"])
slot, kind, formatter = struct.unpack("<QQq", evidence["record"])
if not ((slot, kind, formatter) == (0x64e4d08, 8, 0x2eabb50)):
    raise AssertionError()
print("R_X86_64_RELATIVE", evidence["record"].hex())
write = (4, "9write_str", 0x25e8bf0)
plan = [(36, *write), (99, 9, "10to_hex_raw", slot), (110, *write),
        (175, 4, "21do_reserve_and_handle", 0x231e050)]
mask = set()
placed = bytearray(raw)
for r, (off, k, token, dest) in zip(refs.iter_relocations(), plan, strict=True):
    if not ((r["r_offset"], r["r_info_type"], r["r_addend"]) == (off, k, -4)):
        raise AssertionError()
    if not (raw[off:off+4] == bytes(4)):
        raise AssertionError()
    symbol = symbols.get_symbol(r["r_info_sym"])
    name = symbol.name or obj.get_section(symbol["st_shndx"]).name
    if not (token in name):
        raise AssertionError()
    if k == 4:
        print("local helper extent", token, obj.get_section(symbol["st_shndx"]).data_size)
    w = windows[formatter if k == 9 else dest]
    if not (token in w["label"]):
        raise AssertionError()
    stop = start + off + 4
    call, = [i for i in ins if i.mnemonic == "call" and i.address + i.size == stop]
    if not (call.size == (6 if k == 9 else 5)):
        raise AssertionError()
    struct.pack_into("<i", placed, off, dest-stop)
    print(hex(call.address), call.bytes.hex(), off, k, token, hex(dest), w["id"])
    mask.update(range(off, off+4))
if not (placed == target):
    raise AssertionError()
if not (all(x == y or n in mask for n, (x, y) in enumerate(zip(raw, target)))):
    raise AssertionError()
hits = []
sizes = 0
for s, frame in frames.items():
    if frame["end"] - s == len(raw):
        sizes += 1
        if all(i in mask or image[s-4096+i] == x for i, x in enumerate(raw)):
            hits.append(s)
print("same length", sizes, "fixed-byte matches", list(map(hex, hits)))
if not (hits == [start]):
    raise AssertionError()
for n in range(len(raw)):
    bad = bytearray(target)
    bad[n] ^= 1
    if not (bad != placed):
        raise AssertionError()
    if n in mask:
        off, _, _, dest = next(row for row in plan if row[0] <= n < row[0]+4)
        if not (start + off + 4 + struct.unpack_from("<i", bad, off)[0] != dest):
            raise AssertionError()
print("raw", sum(x == y for x, y in zip(raw, target)), "placed", len(raw), "rejected fixed/operand", len(raw)-len(mask), len(mask))

parent = evidence["body"](0x25ddf30, 1401)
sites = [m.start()+4096 for m in re.finditer(b"[\xe8\xe9]", image)
         if 0x1418300 <= m.start() < 0x63efa00 and
         m.start()+4101+struct.unpack_from("<i", image, m.start()+1)[0] == start]
if not (sites == [0x25de326]):
    raise AssertionError()
evidence["call"](parent, sites[0], start)
args = [i for i in parent if 0x25de30a <= i.address < sites[0]]
evidence["trace"](args)
key = evidence["ref"](args[1])
if not (image[key:key+5] == b"cloid" and args[3].op_str == "ecx, 5"):
    raise AssertionError()
if not (args[0].op_str == "r14, 0x94" and args[-1].op_str == "r8, r14"):
    raise AssertionError()
print("key", hex(key), image[key:key+5], "offset", 148)
