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
assert log.getvalue() == (prior/"comparison.txt").read_text()
v = frame["cursor"]["prev"]
sha, read, frames, crate = (v[k] for k in ("sha", "read", "frames", "crate"))
va = 0x5c3ed40
target = read(va, frames[va]["end"] - va)
assert len(target) == 137
print("node115", sha(v["old"]["raw"]), "prior replay PASS", flush=True)
print("FDE", hex(frames[va]["fde"]), hex(va), hex(va+len(target)), sha(target), flush=True)
print("target", target.hex(), flush=True)
print("old", len(v["code"]), v["code"].hex(), flush=True)
assert v["rel"](0x5c3ef1f) == va
print("native caller", hex(0x5c3ef1f), v["ops"][0x5c3ef1f].bytes.hex(), flush=True)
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
print("source", sha(before.encode()), sha(after.encode()), flush=True)
print("".join(difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                  "examples/string_result.rs", "variant/string_result.rs", n=0)), flush=True)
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
    assert (ref["r_info_type"], ref["r_addend"], sym["st_value"]) == (2, -4, 0)
    pos = ref["r_offset"]
    assert caller.data()[pos-3:pos-1] == bytes.fromhex("488d")
    section = elf.get_section(sym["st_shndx"])
    fn, = [s for s in symbols.iter_symbols() if s["st_shndx"] == sym["st_shndx"]
           and s["st_info"]["type"] == "STT_FUNC"]
    assert fn["st_value"] == 0 and fn["st_size"] == len(section.data())
    print("string_payload PC32", hex(pos), caller.data()[pos-3:pos+4].hex(),
          fn.name, fn["st_size"], flush=True)
    return section.data(), list(refs(section)), elf

short, _, _ = inspect_object(build(widen(before)))
assert len(short) == 130
other, links, _ = inspect_object(build(inline))
assert len(other) == 137 and any("impj" in s.name for _, s in links)
print("inline only rejected", [s.name for _, s in links if "impj" in s.name], flush=True)
raw = build(after)
assert build(after) == raw
print("two builds", sha(raw), flush=True)
body, links, elf = inspect_object(raw)
print("object body", body.hex(), flush=True)
assert len(body) == len(target)
# Fixed placements from earlier core slot and format descriptor replays.
placements = [(0x5c3ed5f, 0x64e0ac0), (0x5c3ed70, 0x64df6c8),
              (0x5c3ed83, 0x4410b7), (0x5c3ed8f, 0x64df6f0),
              (0x5c3ed9f, 0x64df6c8), (0x5c3edb2, 0x43ac68),
              (0x5c3edbe, 0x64df6f0)]
linked = bytearray(body)
for (r, sym), (pc, address) in zip(links, placements, strict=True):
    off = r["r_offset"]
    assert va + off + 4 == pc + v["ops"][pc].size
    assert r["r_addend"] == -4 and body[off:off+4] == bytes(4)
    if pc in v["literals"]:
        assert r["r_info_type"] == 2
        start = sym["st_value"]
        literal = elf.get_section(sym["st_shndx"]).data()[start:start+sym["st_size"]]
        assert literal == v["literals"][pc] == read(address, len(literal))
        print("literal", literal.hex(), flush=True)
    else:
        assert r["r_info_type"] == 9 and sym["st_shndx"] == "SHN_UNDEF"
        assert sym.name == v["names"][pc]
        assert v["core"](pc) == sym.name
    assert v["rel"](pc) == address
    print(hex(off), r["r_info_type"], sym.name, hex(address), flush=True)
    struct.pack_into("<i", linked, off, address + r["r_addend"] - (va + off))
print("resolved", linked.hex(), flush=True)
assert linked == target
for j in range(len(target)):
    bad = bytearray(target)
    bad[j] ^= 1
    assert bad != linked
for badslot in sorted({slot for _, slot in placements}):
    bad = bytearray(body)
    for (rel, _), (_, slot) in zip(links, placements, strict=True):
        off = rel["r_offset"]
        struct.pack_into("<i", bad, off, slot + (slot == badslot) - 4 - (va + off))
    assert bad != target
print("raw", sum(a == b for a, b in zip(body, target)), "resolved", len(target),
      "byte controls", len(target), "distinct shifted destinations", len(set(x[1] for x in placements)), flush=True)

for level in ("0", "3"):
    exe = root/"storage_frame"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-Copt-level="+level, *args,
                    root/"storage_frame.rs", "-o", exe], check=True)
    output = subprocess.check_output([exe], input=frame["fixture"])
    assert output == frame["result"]
    print("frame opt-level", level, len(frame["cases"]), sha(output), flush=True)
