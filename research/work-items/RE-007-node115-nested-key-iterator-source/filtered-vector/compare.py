"""Check full source sections, RELA fields and both target collector FDEs."""
import hashlib
import re
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import re007_oracle_sum_115 as t

if not __debug__ or len(sys.argv) != 2:
    raise SystemExit("expected one primary object and enabled assertions")
obj = Path(sys.argv[1])
data = obj.read_bytes()
image = t.load_image()
print("RE-007 #115", t.SHA256)
digest = lambda x: hashlib.sha256(x).hexdigest()


def section(key):
    row, = [r for r in t.sections(data) if r["name"].startswith(".text.") and key in r["name"]]
    return row["name"], data[row["offset"]:row["offset"]+row["size"]]


def read(va, n):
    pos = image.offset(va)
    return image.blob[pos:pos+n]


def body(va):
    start, end = image.exact_fde(va)
    return read(start, end-start)


name, source = section("collect_rows")
assert source == Path(__file__).with_name("collector.bin").read_bytes()
print(name, len(source), digest(source), source.hex())
relocs = subprocess.check_output(["objdump", "-r", "-j", name, str(obj)], text=True)
fields = []
for line in relocs.splitlines():
    if "R_X86_64_" in line:
        print(line)
        offset, kind, symbol = line.split()
        assert symbol.endswith("-0x0000000000000004")
        fields.append((int(offset, 16), kind, symbol.split("-")[0]))

walk, step = section("Iterator$GT$4next")
reserve, grow = section("do_reserve_and_handle")
print("unmatched next, reserve lengths", len(step), len(grow))
assert len(body(0x5963a10)) == 142
relative = image.relative()
for slot, value in [(0x64df480, 0x6355830), (0x64df498, 0x141e264), (0x64df4a0, 0x635de30)]:
    assert relative[slot] == value
    print("relative", hex(slot), hex(value), read(value, 12).hex())
dyn = subprocess.check_output(["readelf", "-rW", str(t.BINARY)], text=True)
for slot, kind, sym in [(0x64df508, "GLOB_DAT", "memcpy@"), (0x64ee178, "JUMP_SLOT", "_Unwind_Resume@")]:
    line, = [s for s in dyn.splitlines() if s.startswith(f"{slot:016x} ")]
    assert kind in line and sym in line
    print(line.strip())
plt = read(0x63f0a50, 6)
assert plt[:2] == b"\xff\x25" and 0x63f0a56 + struct.unpack("<i", plt[2:])[0] == 0x64ee178
print("resume PLT", plt.hex())


def compare(va, walker, raw):
    # Bind operands to the recorded target edges, never mask other differences.
    edges = [(walk, walker), ("_rjem_malloc", 0x64df480), ("memcpy", 0x64df508),
             (walk, walker), (reserve, 0x5963a10), ("handle_error", 0x64df498),
             ("_rjem_sdallocx", 0x64df4a0), ("_Unwind_Resume", 0x63f0a50)]
    if len(source) != len(raw) or len(raw) != 369:
        return False
    placed = bytearray(source)
    for (off, kind, symbol), (key, dest) in zip(fields, edges, strict=True):
        if key == "handle_error":
            assert re.fullmatch("_R.*5alloc7raw_vec12handle_error", symbol)
        else:
            assert symbol == key
        if dest in (walker, 0x5963a10, 0x63f0a50):
            assert kind == "R_X86_64_PLT32" and source[off-1] == 0xe8
        else:
            assert kind == "R_X86_64_GOTPCREL" and source[off-2:off] == b"\xff\x15"
        assert source[off:off+4] == bytes(4)
        struct.pack_into("<i", placed, off, dest-4-(va+off))
    return placed == raw


for va, walker in [(0x5b90730, 0x5acec10), (0x5b918f0, 0x5acf070)]:
    raw = body(va)
    assert len(body(walker)) == 1113
    print("walker", hex(walker), digest(body(walker)))
    print(hex(va), hex(va+len(raw)), digest(raw), raw.hex())
    assert compare(va, walker, raw)
    assert not compare(va, walker, raw[:-1])
    assert not compare(va, 0x5acf070 if walker == 0x5acec10 else 0x5acec10, raw)
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        assert not compare(va, walker, bad)
    print("raw equal", sum(a == b for a, b in zip(source, raw)), "of", len(raw),
          "placed equal", len(raw), "rejected", len(raw), "byte flips + truncation + wrong walker")
