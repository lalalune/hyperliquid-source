"""Check launch stage drop glue and both cleanup edges. Run at repository root."""
import contextlib
import hashlib
import io
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

root = Path(__file__).parent
prev = root.parent / "join-fallback-15e3180"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    join = runpy.run_path(str(prev / "replay.py"))
assert log.getvalue() == (prev / "offline.txt").read_text()
spawn = join["ctx"]
ctx = spawn["ctx"]
print(ctx["digest"], "join replay", hashlib.sha256(log.getvalue().encode()).hexdigest(), flush=True)
record, edge, slot, window = (spawn[k] for k in ("record", "edge", "slot", "window"))


def build(folder, name):
    with tempfile.TemporaryDirectory() as tmp:
        obj = Path(tmp) / "probe.o"
        cmd = ["rustc", "--edition=2021", "--crate-type=cdylib", "-O", "--emit=obj",
               name + ".rs", "-o", obj]
        subprocess.run(cmd, cwd=folder, check=True)
        data = obj.read_bytes()
        subprocess.run(cmd, cwd=folder, check=True)
        assert obj.read_bytes() == data
    print(cmd[:-2], "two builds", hashlib.sha256(data).hexdigest(), flush=True)
    return ELFFile(io.BytesIO(data))


def compare(elf, name, base, target, specs):
    raw = elf.get_section_by_name(name).data()
    print(name, hex(base), "raw", raw.hex(), "target", target.hex(), flush=True)
    assert len(raw) == len(target)
    rel = elf.get_section_by_name(".rela" + name)
    symbols = elf.get_section(rel["sh_link"])
    placed = bytearray(raw)
    for r, (off, kind, symbol, dest) in zip(rel.iter_relocations(), specs, strict=True):
        sym = symbols.get_symbol(r["r_info_sym"])
        actual = sym.name or elf.get_section(sym["st_shndx"]).name
        assert (actual, sym["st_value"], r["r_offset"], r["r_info_type"], r["r_addend"]) == (
            symbol, 0, off, kind, -4)
        assert kind in (4, 9)
        print(off, kind, actual, -4, hex(dest), flush=True)
        struct.pack_into("<i", placed, off, dest - 4 - base - off)
    assert placed == target, [(i, x, y) for i, (x, y) in enumerate(zip(placed, target)) if x != y]
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        assert bad != placed
    print("raw matches", sum(x == y for x, y in zip(raw, target)), "placed", len(target),
          "masks 0, single-bit controls", len(target), flush=True)


def table(base, offset):
    start = ctx["elf"].get_section_by_name(".eh_frame")["sh_addr"]
    assert re.search(rf"^{offset:08x} .* FDE .* pc={base:016x}\.\.", ctx["frames"], re.M)
    field = start + offset + 17
    assert window(field - 1, 1) == b"\x04"
    addr = field + struct.unpack("<i", window(field, 4))[0]
    head = window(addr, 4)
    assert head[:3] == bytes.fromhex("ffff01") and head[3] < 128
    data = window(addr, 4 + head[3])
    print("LSDA", hex(addr), data.hex(), flush=True)
    return data


left = record(0x146dd90, 0x146de44, "i3929-hse3")
base = 0x15dc090
line, = re.findall(r"^\w+ .* FDE .* pc=00000000015dc090\.\.00000000015dc139$", ctx["frames"], re.M)
print(line, flush=True)
ctx["show"](base, base + 169)
target = window(base, 169)
print("stage sha256", hashlib.sha256(target).hexdigest(), flush=True)
assert table(0x146dd90, 0x39a374) == bytes.fromhex("ffff010c2c057d0043057f00486c0000")
for site in [0x146de01, 0x146de36, 0x15dc101, 0x15e7674, 0x15e76a4]:
    edge(site, 0x64df4a0)
slot(0x64df4a0, 0x635de30)
for site in [0x146de3f, 0x15dc11e, 0x15dc134]:
    edge(site, 0x63f0a50)
edge(0x63f0a50, 0x64ee178)
line, = re.findall(r"^00000000064ee178 .* R_X86_64_JUMP_SLOT .* _Unwind_Resume@GCC_3.0 \+ 0$", ctx["relocs"], re.M)
print(line, flush=True)
elf = build(root, "stage")
lsda = table(base, 0x3b5430)
compiled = elf.get_section_by_name(".gcc_except_table.dispose_stage").data()
print("compiler LSDA with padding", compiled.hex(), flush=True)
assert compiled == lsda + bytes(3)
assert lsda == bytes.fromhex("ffff010d200593010043057d0048610000")
helpers = []
for key, dest, label, site in [("one", 0x15e7650, "fde-twin", 0x15dc116),
                               ("zero", 0x15e7680, "foundation-scheduled", 0x15dc12c)]:
    edge(site, dest)
    data = record(dest, dest + 43, label)
    section, = [s.name for s in elf.iter_sections() if s.name.startswith(
        ".text._ZN5stage" + str(len(key)) + key + "17h")]
    compare(elf, section, dest, data, [(38, 9, "release_" + key, 0x64df4a0)])
    helpers.append(section)
resume = "_Unwind_Resume"
specs = [(115, 9, "release", 0x64df4a0), (135, 4, helpers[0], 0x15e7650),
         (143, 4, resume, 0x63f0a50), (157, 4, helpers[1], 0x15e7680),
         (165, 4, resume, 0x63f0a50)]
compare(elf, ".text.dispose_stage", base, target, specs)
for off, wrong in [(135, 0x15e7680), (157, 0x15e7650)]:
    assert target[off:off+4] != struct.pack("<i", wrong - base - off - 4)
print("both swapped cleanup destinations rejected", flush=True)
