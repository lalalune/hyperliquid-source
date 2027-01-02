"""Rebuild a storage visitor variant without disturbing earlier evidence."""
import contextlib
import difflib
import io
from pathlib import Path
import runpy
import shutil
import struct
import subprocess

from elftools.elf.elffile import ELFFile

prior = Path(__file__).resolve().parent.parent / "string-frame"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    frame = runpy.run_path(str(prior/"replay.py"))
if not (log.getvalue() == (prior/"comparison.txt").read_text()):
    raise AssertionError()
v = frame["cursor"]["prev"]
sha, read, frames, crate = (v[k] for k in ("sha", "read", "frames", "crate"))
va = 0x5c3ed40
target = read(va, frames[va]["end"] - va)
if not (len(target) == 137):
    raise AssertionError()
print("node115", sha(v["old"]["raw"]), "prior replay PASS")
print("FDE", hex(frames[va]["fde"]), hex(va), hex(va+len(target)), sha(target))
print("target", target.hex())
print("old", len(v["code"]), v["code"].hex())
if not (v["rel"](0x5c3ef1f) == va):
    raise AssertionError()
print("native caller", hex(0x5c3ef1f), v["ops"][0x5c3ef1f].bytes.hex())
root = Path("work/i3918/utf8")
root.mkdir(exist_ok=True)
for name in ("storage_frame.rs", "storage_result.rs", "string_cursor.rs"):
    shutil.copyfile(crate/"examples"/name, root/name)
src = root/"string_result.rs"
before = (crate/"examples"/src.name).read_text()
inline = before.replace("    fn fmt(", "    #[inline(always)]\n    fn fmt(")
def widen(text):
    return text.replace("index: usize", "index: u64").replace(
        "index: error.valid_up_to(),", "index: error.valid_up_to() as u64,")

after = widen(inline)
print("source", sha(before.encode()), sha(after.encode()))
print("".join(difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                  "examples/string_result.rs", "variant/string_result.rs", n=0)))
args = ["--extern", "node115_storage_value_decode=work/i3918/libstorage.rlib",
        "-C", "relocation-model=pie"]
obj = root/"visitor.o"
def build(text):
    src.write_text(text)
    v["rust"](*args, "--emit=obj", src, "-o", obj)
    return obj.read_bytes()

def inspect_object(raw):
    elf = ELFFile(io.BytesIO(raw))
    symbols = elf.get_section_by_name(".symtab")
    def refs(section):
        for r in elf.get_section_by_name(".rela"+section.name).iter_relocations():
            yield r, symbols.get_symbol(r["r_info_sym"])
    caller, = [s for s in elf.iter_sections()
               if s.name.startswith(".text.") and "string_payload" in s.name]
    (ref, sym), = [(r, s) for r, s in refs(caller)
                   if isinstance(s["st_shndx"], int) and "Display" in elf.get_section(s["st_shndx"]).name]
    if not ((ref["r_info_type"], ref["r_addend"], sym["st_value"]) == (2, -4, 0)):
        raise AssertionError()
    pos = ref["r_offset"]
    if not (caller.data()[pos-3:pos-1] == bytes.fromhex("488d")):
        raise AssertionError()
    section = elf.get_section(sym["st_shndx"])
    fn, = [s for s in symbols.iter_symbols() if s["st_shndx"] == sym["st_shndx"]
           and s["st_info"]["type"] == "STT_FUNC"]
    if not (fn["st_value"] == 0 and fn["st_size"] == len(section.data())):
        raise AssertionError()
    print("string_payload PC32", hex(pos), caller.data()[pos-3:pos+4].hex(),
          fn.name, fn["st_size"])
    return section.data(), list(refs(section)), elf

short, _, _ = inspect_object(build(widen(before)))
if not (len(short) == 130):
    raise AssertionError()
other, links, _ = inspect_object(build(inline))
if not (len(other) == 137 and any("impj" in s.name for _, s in links)):
    raise AssertionError()
print("inline only rejected", [s.name for _, s in links if "impj" in s.name])
raw = build(after)
if not (build(after) == raw):
    raise AssertionError()
print("two builds", sha(raw))
body, links, elf = inspect_object(raw)
print("object body", body.hex())
if not (len(body) == len(target)):
    raise AssertionError()
# Fixed placements from earlier core slot and format descriptor replays.
placements = [(0x5c3ed5f, 0x64e0ac0), (0x5c3ed70, 0x64df6c8),
              (0x5c3ed83, 0x4410b7), (0x5c3ed8f, 0x64df6f0),
              (0x5c3ed9f, 0x64df6c8), (0x5c3edb2, 0x43ac68),
              (0x5c3edbe, 0x64df6f0)]
linked = bytearray(body)
for (r, sym), (pc, address) in zip(links, placements, strict=True):
    off = r["r_offset"]
    if not (va + off + 4 == pc + v["ops"][pc].size):
        raise AssertionError()
    if not (r["r_addend"] == -4 and body[off:off+4] == bytes(4)):
        raise AssertionError()
    if pc in v["literals"]:
        if not (r["r_info_type"] == 2):
            raise AssertionError()
        start = sym["st_value"]
        literal = elf.get_section(sym["st_shndx"]).data()[start:start+sym["st_size"]]
        if not (literal == v["literals"][pc] == read(address, len(literal))):
            raise AssertionError()
        print("literal", literal.hex())
    else:
        if not (r["r_info_type"] == 9 and sym["st_shndx"] == "SHN_UNDEF"):
            raise AssertionError()
        if not (sym.name == v["names"][pc]):
            raise AssertionError()
        if not (v["core"](pc) == sym.name):
            raise AssertionError()
    if not (v["rel"](pc) == address):
        raise AssertionError()
    print(hex(off), r["r_info_type"], sym.name, hex(address))
    struct.pack_into("<i", linked, off, address + r["r_addend"] - (va + off))
print("resolved", linked.hex())
if not (linked == target):
    raise AssertionError()
for j in range(len(target)):
    bad = bytearray(target)
    bad[j] ^= 1
    if not (bad != linked):
        raise AssertionError()
for badslot in sorted({slot for _, slot in placements}):
    bad = bytearray(body)
    for (rel, _), (_, slot) in zip(links, placements, strict=True):
        off = rel["r_offset"]
        struct.pack_into("<i", bad, off, slot + (slot == badslot) - 4 - (va + off))
    if not (bad != target):
        raise AssertionError()
print("raw", sum(a == b for a, b in zip(body, target)), "resolved", len(target),
      "byte controls", len(target), "distinct shifted destinations", len(set(x[1] for x in placements)))

for level in ("0", "3"):
    exe = root/"storage_frame"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-Copt-level="+level, *args,
                    root/"storage_frame.rs", "-o", exe], check=True)
    output = subprocess.check_output([exe], input=frame["fixture"])
    if not (output == frame["result"]):
        raise AssertionError()
    print("frame opt-level", level, len(frame["cases"]), sha(output))
