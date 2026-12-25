"""Static #115 comparison and offline Rust probe. Run from the repository root."""
import hashlib
from pathlib import Path
import re
import subprocess as sp
import sys

sys.path.insert(0, "tools")
import hip3_disabled_state_codec_115 as h

root = Path(__file__).parent
src = Path("src/node115-hip3-disabled-state-codec/src/lib.rs")
work = Path("work/regjson")
work.mkdir(parents=True, exist_ok=True)
data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == h.SHA115
print("RE-010 #3920 Linux x86-64", h.SHA115)
img = h.Image(data)
read = img.read
fde = {f["start"]: f["end"] for f in h.fde_extents.fde_extents(data)[1]}
obj = work / "codec.o"
lib = work / "libcodec.rlib"
probe = work / "probe"


def run(*args, **kw):
    return sp.check_output(args, text=True, **kw)


print(run("rustc", "--version").strip(), run("objdump", "--version").splitlines()[0])
flags = ["rustc", "--edition=2021", "-Crelocation-model=pie"]
inputs = [b for b in h.visitor_inputs() if b.decode(errors="ignore").encode() == b]
inputs.extend(["é\n`".encode(), "🦀".encode(), b"Na\0", b"m at line 2 column 3"])
outputs = []
for opt in ("0", "3"):
    cmd = flags + ["-Copt-level=" + opt]
    run(*cmd, "--crate-name=codec", "--crate-type=rlib", src,
        f"--emit=obj={obj},link={lib}")
    run(*cmd, root / "probe.rs", "--extern", f"codec={lib}", "-o", probe)
    outputs.append(run(probe, input="".join(b.hex()+"\n" for b in inputs)).splitlines())

symbols = run("objdump", "-t", obj).splitlines()
[body] = [s.split()[3] for s in symbols if " F " in s and "9visit_str" in s]


def section(name):
    tmp = work / "section"
    tmp.unlink(missing_ok=True)
    run("objcopy", "--dump-section", f"{name}={tmp}", obj, work / "copy.o")
    return tmp.read_bytes()


def relocs(name):
    rows = run("objdump", "-r", "-j", name, obj).splitlines()
    return [(int(i, 16), t, v) for i, t, v in
            (row.split() for row in rows if " R_X86_64_" in row)]


def rip(end):
    return end + int.from_bytes(read(end-4, 4), "little", signed=True)


def equal(a, b):
    assert len(a) == len(b)
    return sum(x == y for x, y in zip(a, b))


raw = section(body)
print("object body sha256", hashlib.sha256(raw).hexdigest())
print("rust", body, raw.hex())
rel = relocs(body)
assert [(i, t) for i, t, v in rel] == [
    (i, "R_X86_64_PC32") for i in (20, 102, 110, 157)
] + [(179, "R_X86_64_PLT32")]
assert all(re.search(r"-0x0*4$", v) for _, _, v in rel)
table, first, last, pool, call = [v.rsplit("-", 1)[0] for _, _, v in rel]
assert "UnknownVariant15expected_one_of" in call
assert section(table) == bytes(68)
cells = relocs(table)
assert len(cells) == 17
names = []
slots = section(pool)
assert len(slots) == 64
for n, (i, t, v) in enumerate(relocs(pool)):
    assert i == n*16 and t == "R_X86_64_64"
    name = section(v)
    assert slots[i:i+16] == bytes(8) + len(name).to_bytes(8, "little")
    names.append(name)
assert len(names) == 4
print("rust names", names, slots.hex())
for entry, jt, base, helper, custom in [
        (0x2b954f0, 0x6075a8, 0x644cbe8, 0x2cf1360, 0x2e31fb0),
        (0x4446dd0, 0x7ccb3c, 0x648a5b8, 0x45a8fe0, 0x46f32c0)]:
    assert fde[entry] == entry + len(raw) == entry + 199
    target = read(entry, len(raw))
    print("FDE", hex(entry), hex(fde[entry]), target.hex())
    for va in (helper, custom, 0x5c4f1a0):
        blob = read(va, fde[va]-va)
        print("callee", hex(va), hex(fde[va]), hashlib.sha256(blob).hexdigest(), blob.hex())
    assert rip(helper + 0x70) == 0x64dfee0
    assert rip(helper + 0x7c) == 0x4365be and rip(helper + 0x86) == custom
    fmt = read(0x4365be, 34)
    assert fmt == b'\x11unknown variant `\xc0\x0c`, expected \xc0\0'
    refs = img.relative_addends([base+16*i for i in range(4)] + [0x64dfee0])
    assert refs[0x64dfee0][1] == 0x5c4f1a0
    for i, name in enumerate(names):
        slot = base + 16*i
        pos, va = refs[slot]
        print("name", hex(slot), data[pos:pos+24].hex(), hex(va), read(va,len(name)).hex())
        assert read(slot+8, 8) == slots[16*i+8:16*i+16]
        assert read(va, len(name)) == name
    jumps = bytearray()
    for n, (i, t, v) in enumerate(cells):
        assert i == n*4 and t == "R_X86_64_PC32" and v.startswith(body+"+")
        delta = int(v.split("+")[1], 16) - i
        assert 0 <= delta < len(raw)
        jumps.extend((entry + delta - jt).to_bytes(4, "little", signed=True))
    assert jumps == read(jt, 68)
    print("switch", hex(jt), jumps.hex())
    for sym, va in [(first, 0x450550), (last, 0x450fb0)]:
        [row] = [s.split() for s in symbols if s.endswith(" " + sym)]
        off = int(row[0], 16)
        literal = section(row[2])[off:off+16]
        assert literal == read(va, 16)
        print("SIMD", hex(va), literal.hex())
    placed = bytearray(raw)
    for (i, t, v), va in zip(rel, (jt, 0x450550, 0x450fb0, base, helper)):
        print(hex(i), t, v, hex(va))
        placed[i:i+4] = (va-entry-i-4).to_bytes(4, "little", signed=True)
    print("placed", placed.hex(), "raw", equal(raw,target), "placed", equal(placed,target))
    assert placed == target
    for i in (0x26, 20, 102, 110, 157, 179):
        bad = placed.copy()
        bad[i] ^= 1
        assert equal(bad, target) == 198
        print("rejected flip", hex(i), 198)
    quote = read(rip(0x5c4f216), 6)
    assert quote == b'\x01`\xc0\x01`\0'
    expected = read(rip(0x5c4f1e0), 7) + read(rip(0x5c4f2c3), 2).join(
        quote[1:2]+n+quote[4:5] for n in names)
    want = []
    for b in inputs:
        (status, tag, shown, _), _ = h.run_visitor(
            img, entry, "str", "result", "disabled_state", {helper:h.unknown_ptr_stub},
            {helper:"unknown_variant_result"}, b, base)
        if status == "ok":
            want.append(f"ok {tag}")
        else:
            assert shown == b
            want.append("err " + (fmt[1:18]+shown+fmt[20:32]+expected).hex())
    assert outputs[0] == outputs[1] == want
    print("O0 and O3 matches", len(want), "ok", sum(x.startswith("ok") for x in want))
    for b, result in list(zip(inputs, want))[-4:]:
        print(b.hex(), result)

    sites = ((0x1df030f, 0x1e20589) if entry == 0x2b954f0
             else (0x3f7d95f, 0x3fb9529))
    for site, slot, success in zip(sites, (24, 16), (29, 12)):
        [start] = [a for a, end in fde.items() if a <= site < end]
        assert site + success + 5 <= fde[start]
        assert read(site, 1) == b'\xe8' and rip(site + 5) == entry
        assert read(site-5, 5) == bytes.fromhex("488d7c24") + bytes([slot])
        assert read(site+5, 5) == bytes([0x80, 0x7c, 0x24, slot, 1])
        assert read(site+success, 5) in (
            bytes.fromhex("0fb64c2419"), bytes.fromhex("0fb6442411"))
        print("caller FDE", hex(start), hex(fde[start]), "call", hex(site),
              read(site-10, success+15).hex())
