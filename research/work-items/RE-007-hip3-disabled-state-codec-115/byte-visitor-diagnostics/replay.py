"""Run from repository root. Only the independently built Rust probe executes."""
import hashlib
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, "tools")
import hip3_disabled_state_codec_115 as h

packet = Path(__file__).parent
work = Path("work/dexdiag")
work.mkdir(parents=True, exist_ok=True)
crate = Path("src/node115-hip3-disabled-state-codec")
data = Path("artifacts/node/115/hl-node").read_bytes()
sha = hashlib.sha256(data).hexdigest()
assert sha == h.SHA115
print("RE-010 #3920 node115", sha)
img = h.Image(data)
read = img.read
fde = {row["start"]: row["end"] for row in h.fde_extents.fde_extents(data)[1]}
entry = 0x2b95310
helper = 0x17fbba0
display = 0x5c4f1a0
pool = 0x644cbe8
lossy, free = 0x64df640, 0x64df4a0
slots = [pool + 16*i for i in range(4)]
rel = img.relative_addends(slots + [lossy, free, 0x64dfee0])
for slot, (pos, va) in sorted(rel.items()):
    print("RELATIVE", hex(slot), hex(va), data[pos:pos+24].hex())
assert [rel[s][1] for s in (lossy, free, 0x64dfee0)] == [0x141ca00, 0x635de30, display]
for va in (entry, helper, display, 0x141ca00, 0x18be120):
    body = read(va, fde[va]-va)
    print("FDE", hex(va), hex(fde[va]), hashlib.sha256(body).hexdigest())
    if va in (entry, helper, display):
        print(body.hex())
assert fde[entry] == 0x2b954e8

def rip(end):
    return end + int.from_bytes(read(end-4, 4), "little", signed=True)

assert rip(0x2b9546c) == lossy and rip(0x2b954be) == free
assert rip(0x2b954e0) == free and rip(0x2b95490) == helper
assert rip(0x2b9547d) == pool and rip(0x17fbc02) == 0x64dfee0
assert rip(0x17fbc1b) == 0x18be120
names = [read(rel[s][1], int.from_bytes(read(s+8, 8), "little")) for s in slots]
outer = read(rip(0x17fbc0e), 34)
quote = read(rip(0x5c4f216), 6)
prefix = read(rip(0x5c4f1e0), 7)
separator = read(rip(0x5c4f2c3), 2)
assert rip(0x5c4f2ef) == rip(0x5c4f216)
print("names", names, "format", outer, quote, prefix, separator)
assert outer == b'\x11unknown variant `\xc0\x0c`, expected \xc0\0'
assert quote == b'\x01`\xc0\x01`\0'
expected = prefix + separator.join(quote[1:2]+n+quote[4:5] for n in names)
roles = {("slot", lossy): "lossy", ("slot", free): "free", helper: "unknown_variant_tagged"}
stubs = {("slot", lossy): h.lossy_stub, ("slot", free): h.free_stub, helper: h.unknown_fill_stub}
inputs = h.visitor_inputs() + [b"m\xe2\x82", b"\xed\xa0\x80", b"`\xc3\xa9"]
want = []
owned = success = 0
for raw in inputs:
    (status, word, shown, freed), _ = h.run_visitor(
        img, entry, "bytes", "tagged", "disabled_state", stubs, roles, raw, pool)
    if status == "ok":
        success += 1
        want.append(f"ok:{word:#x}")
    else:
        assert freed == (shown != raw)
        owned += freed
        want.append("err:" + (outer[1:18]+shown+outer[20:32]+expected).hex())
corpus = "".join(x.hex()+"\n" for x in inputs)
for opt in ("0", "3"):
    lib = work / "libcodec.rlib"
    exe = work / "probe"
    flags = ["rustc", "--edition=2021", "-Copt-level="+opt]
    subprocess.run(flags+["--crate-name", "node115_hip3_disabled_state_codec", "--crate-type=rlib",
                          crate/"src/lib.rs", "-o", lib], check=True)
    subprocess.run(flags+[packet/"probe.rs", "--extern", "node115_hip3_disabled_state_codec="+str(lib),
                          "-o", exe], check=True)
    got = subprocess.check_output([exe], input=corpus, text=True).splitlines()
    assert len(want) == len(got)
    for raw, a, b in zip(inputs, want, got):
        assert a == b, (raw, a, b)
    print("opt", opt, "matched", len(got), "ok", success, "owned", owned,
          "borrowed errors", len(got)-owned-success, hashlib.sha256("\n".join(got).encode()).hexdigest())
    for i in (0, 1, -3, -2, -1):
        print(inputs[i].hex(), got[i])
    for old, new in ((b"ValidatorDisabled", b"ValidatorDisableD"), (b"\xef\xbf\xbd", b"?")):
        count = sum(s.replace(old.hex(), new.hex()) != a for s, a in zip(want, got))
        assert count
        print("mutation", old, new, "mismatches", count)
