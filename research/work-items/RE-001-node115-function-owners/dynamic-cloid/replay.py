"""RE-001 #11362. Join the two dynamic Cloid calls to a whole Rust symbol."""
import contextlib
import io
import runpy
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
start = 0x260e230
ins = evidence["body"](start, 346)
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
write = (4, "9write_str", 0x25e8750)
plan = [(46, *write), (105, 9, "10to_hex_raw", slot), (116, *write),
        (251, 4, "11finish_grow", 0x231dc90), (333, 4, "21do_reserve_and_handle", 0x231e050)]
mask = set()
placed = bytearray(raw)
for r, (off, k, token, dest) in zip(refs.iter_relocations(), plan, strict=True):
    if not ((r["r_offset"], r["r_info_type"], r["r_addend"]) == (off, k, -4)):
        raise AssertionError()
    if not (raw[off:off+4] == bytes(4)):
        raise AssertionError()
    if not (token in symbols.get_symbol(r["r_info_sym"]).name):
        raise AssertionError()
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
if not ({n for n, (x, y) in enumerate(zip(raw, target)) if x != y} == mask):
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
print("raw", len(raw)-len(mask), "placed", len(raw), "rejected fixed/operand", len(raw)-len(mask), len(mask))

short = compiled(sys.argv[2])[1].data()
diffs = [(i, x, y) for i, (x, y) in enumerate(zip(raw, short, strict=True)) if x != y]
print("15-byte control", sha(short), diffs)
if not (diffs == [(93, 16, 15)]):
    raise AssertionError()
