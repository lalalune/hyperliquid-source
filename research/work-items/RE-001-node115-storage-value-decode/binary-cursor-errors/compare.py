"""Run from the repository root. No target execution."""
import contextlib
import io
import runpy
import struct
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


here = Path(__file__).resolve().parent
log = io.StringIO()
with contextlib.redirect_stdout(log):
    old = runpy.run_path(str(here.parent / "word-visitor-identity/replay.py"))
assert log.getvalue() == (here / "visitor-replay.txt").read_text()
read, frames, sha = (old[k] for k in ("read", "frames", "sha"))
print("node115", sha(old["target"]), "Capstone", capstone.__version__)
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
instructions = {}
for start, end in [(0x3151e90, 0x31526a2), (0x3046740, 0x30467da)]:
    assert frames[start]["end"] == end
    body = read(start, end - start)
    print(hex(start), hex(end), "fde", hex(frames[start]["fde"]), sha(body))
    for ins in cs.disasm(body, start):
        instructions[ins.address] = ins
for start, end in [
    (0x3151e9f, 0x3151f28), (0x315209e, 0x31520d7), (0x3152172, 0x3152195),
    (0x31521d7, 0x31521f7), (0x31522c9, 0x3152311), (0x3152348, 0x315235f),
    (0x3152424, 0x315243e), (0x3046740, 0x30467da)
]:
    pc = start
    while pc < end:
        ins = instructions[pc]
        print(hex(pc), ins.bytes.hex(), (ins.mnemonic + " " + ins.op_str).rstrip())
        pc += ins.size
    assert pc == end

for marker, entry in [(0xc4, 0x3152172), (0xc5, 0x31520bd), (0xc6, 0x315209e)]:
    table = 0x6b0dc0
    raw = read(table + marker * 4, 4)
    assert table + struct.unpack("<i", raw)[0] == entry
    print("marker", hex(marker), raw.hex(), hex(entry))

# Check the branch senses, update destinations and error discriminants
# independently of the enclosing ELF digest.
facts = {
    0x3151ed8: "mov byte ptr [rdi + 8], 0",
    0x31520aa: "jb 0x31520cf", 0x31520c9: "jae 0x31522c9",
    0x31520cf: "add rax, r8", 0x31520d2: "jmp 0x31521d7",
    0x3152179: "je 0x31521e3", 0x31521d7: "mov qword ptr [rsi + 0x10], rax",
    0x31521db: "mov qword ptr [rsi + 0x18], 0", 0x31521e3: "mov byte ptr [rdi + 8], 1",
    0x31522e5: "sub r8, rcx", 0x31522e8: "jb 0x3152348",
    0x31522ee: "mov qword ptr [rsi + 0x10], r9", 0x31522f2: "mov qword ptr [rsi + 0x18], r8",
    0x3152307: "call 0x43ca520", 0x3152348: "mov byte ptr [rdi + 8], 1",
    0x315234c: "movabs rax, 0x2500000003", 0x3152424: "mov qword ptr [rdi], 1",
    0x30467bd: "mov byte ptr [rbx], 6",
}
for pc, expected in facts.items():
    ins = instructions[pc]
    assert ins.mnemonic + " " + ins.op_str == expected, hex(pc)
    corrupt = bytearray(ins.bytes)
    corrupt[-1] ^= 1
    assert _strict_all(i.mnemonic + " " + i.op_str != expected for i in cs.disasm(corrupt, pc, 1))
print("semantic mutations rejected", len(facts))

def renderer(obj):
    symbol, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
               if "6render" in s.name and s["st_info"]["type"] == "STT_FUNC"]
    data = obj.get_section(symbol["st_shndx"]).data()
    assert len(data) == symbol["st_size"]
    return data

before = bytes.fromhex((here / "before.hex").read_text())
after = renderer(old["obj"])
native = read(0x3046740, 154)
stores = read(0x30467a3, 29)
print("target", len(native), sha(native), native.hex())
for label, code in [("before", before), ("after", after)]:
    print(label, len(code), sha(code), code.hex(), "store offset", code.find(stores))
assert stores not in before and after[0x6e:0x8b] == stores and after.count(stores) == 1
assert len(after) != len(native)
print("store sequence", stores.hex(), "29/29 raw. Full extent mismatch.")

# Shared static message and distinct packed payload error.
def rip(pc, length):
    return pc + length + struct.unpack("<i", read(pc + length - 4, 4))[0]

assert rip(0x31521e7, 7) == 0x64622f0
assert rip(0x3151edc, 5) == 0x31521e7
old["relative"](0x64622f0, 0x7930c4)
descriptor = read(0x64622f0, 24)
assert struct.unpack("<QQQ", descriptor) == (0, 27, 37)
text = read(0x7930c4, 27)
assert text == b"failed to fill whole buffer"
print("read descriptor", descriptor.hex(), text.hex(), text.decode())
for pc, dest in [(0x304675d, 0x141e3a0), (0x3046770, 0x6355830), (0x30467d4, 0x141e264)]:
    old["relative"](rip(pc, 6), dest)
slot = rip(0x3046787, 6)
assert slot == 0x64df508
elf = old["image"]
entry, = [(info, add) for site, info, add in struct.iter_unpack(
    "<QQq", elf.get_section_by_name(".rela.dyn").data()) if site == slot]
assert entry == ((7 << 32) | 6, 0)
assert elf.get_section_by_name(".dynsym").get_symbol(7).name == "memcpy"
print("GLOB_DAT", hex(slot), "memcpy")

# Check previous dependency placements separately from the owned Rust build.
import json

shard = Path("research/byte-windows/dep-vendored-crates-05.json")
assert str(shard) in json.loads(Path("research/byte-windows.json").read_text())["shards"]
wanted = {0x43ca520, 0x43513c0, 0x2f7fe90, 0x3046740}
for row in json.loads(shard.read_text())["windows"]:
    va = row["start"]
    if va not in wanted:
        continue
    assert row["target"] == "node115" and row["dependency"] == "vendored-crates"
    assert row["end"] == frames[va]["end"]
    src = row["source"]
    count = row["end"] - va
    assert count == src["length"]
    with Path(src["path"]).open("rb") as file:
        file.seek(src["offset"])
        placed = file.read(count)
    assert placed == read(va, count)
    assert sha(placed) == row["target_body_sha256"] == src["body_sha256"]
    print("prior dependency", row["id"], count, sha(placed))
    wanted.remove(va)
assert not wanted
