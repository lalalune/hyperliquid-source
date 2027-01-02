"""RE-012 shared role auxiliary unwind path."""
import sys
from pathlib import Path
from box_compare import compare, edge, frames, record, elf, text, section, run, sha

record(frames, 0x5a39fb0, 0x5a3a14e)
edge(0x5a39fbe, "4883c718e8", 0x5a50170)
edge(0x5a3a134, "488b3b488b7308e8", 0x5a47670)
compare(Path(__file__).with_name("payload.rs"), 0x5a47670, 0x5a476f2,
        [(i, "_rjem_sdallocx", 0x64df4a0) for i in (67,118)] +
        [(126, "_Unwind_Resume", 0x63f0a50)],
        ("Box<dyn Payload>", "Box<u64>"))

# Rebuild without the cold-callsite override to retain the original mismatch.
for root in map(Path, sys.argv[1:]):
    deps = root/"target/x86_64-unknown-linux-gnu/release/deps"
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    out = root/"payload"
    obj = out/"default.o"
    run("rustc", "+1.95.0", "--edition=2021", "--crate-type=bin", "-O",
        "-Ccodegen-units=1", "--emit=obj", "-L", f"dependency={deps}",
        "--extern", f"tikv_jemallocator={lib}", Path(__file__).with_name("payload.rs"), "-o", obj)
    raw = section(obj, ".text.release", out)
    print("default", len(raw), sha(raw), raw.hex())
    print(run("objdump", "-r", obj).split("RELOCATION RECORDS FOR [.text.release]:")[1].split("\n\n")[0])
    if not (len(raw) == 99):
        raise AssertionError()

# Decode caller call-site ranges, including the nested panic region.
base = 0x5a39fb0
p = 0xca6ed8 + 0x6fb228 + 17
if not (elf[p-1] == 4):
    raise AssertionError()
lsda = p + int.from_bytes(elf[p:p+4], "little", signed=True)
if not (lsda == 0x3e448c and elf[lsda:lsda+5] == bytes.fromhex("ff9b290122")):
    raise AssertionError()
print("caller LSDA", hex(lsda), elf[lsda:lsda+48].hex())
data = iter(elf[lsda+5:lsda+5+34])


def number():
    value = shift = 0
    while True:
        digit = next(data)
        value |= (digit & 127) << shift
        if digit < 128:
            return value
        shift += 7


regions = []
for _ in range(6):
    start, size, handler, action = [number() for _ in range(4)]
    regions.append((start, size, handler, action))
    print("region", hex(base+start), hex(size), hex(base+handler) if handler else "-", action)
if not (not list(data)):
    raise AssertionError()
if not (regions[:3] == [(18,5,368,0), (150,5,385,0), (239,5,315,0)]):
    raise AssertionError()
edge(0x5a3a046, "e8", 0x4e511c0)
edge(0x5a3a120, "4989c6488dbb80020000e8", 0x4ecfce0)
pad = text(0x5a3a12f, 5)
print("convergence", hex(0x5a3a12f), pad.hex())
if not (pad.hex() == "eb034989c6"):
    raise AssertionError()
# Vtable dispatch on ordinary cleanup can fail too. That landing pad must
# release the allocation without calling the payload destructor again.
print("inline dispatch", text(0x5a3a090, 20).hex())
if not (text(0x5a3a0a2, 2) == bytes.fromhex("ffd0")):
    raise AssertionError()
edge(0x5a3a112, "ff15", 0x64df4a0)
edge(0x5a3a11b, "e8", 0x63f0a50)
if not (regions[4] == (378, 22, 408, 1)):
    raise AssertionError()
edge(0x5a3a148, "ff15", 0x64df4c0)
print("inline failure path", text(0x5a3a0eb, 0x35).hex())
