"""Compare portable Rust metadata methods to #115 instruction-derived models."""
from pathlib import Path
import hashlib
import math
import struct
import subprocess
import sys
import tempfile

import capstone as cs

sys.path.insert(0, "tools")
import spot_scale_select_1310_115 as prior
from fde_extents import fde_extents, sections

if not __debug__:
    raise SystemExit("assertions required")
packet = Path(__file__).resolve().parent
node = prior.TARGET.read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
assert sha(node) == prior.SHA
print("RE-004 #115", sha(node), sys.version.split()[0], cs.__version__)
_, fdes, _ = fde_extents(node)
ends = {f["start"]: f["end"] for f in fdes if f["section"] == ".text"}
sec, = [s for s in sections(node) if s["name"] == ".rela.dyn"]
off = sec["offset"]
relative = {v: a for v, k, a in struct.iter_unpack("<QQq", node[off:off+sec["size"]]) if k == 8}
assert relative[prior.HELPER_SLOT] == prior.HSTART
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def body(v):
    return node[v-4096:ends[v]-4096]


def canonical(v, data, log=False):
    """Compare instruction bytes with RIP displacements resolved to absolute VAs."""
    result = []
    for i in md.disasm(data, v):
        dest = None
        raw = i.bytes
        if any(o.type == cs.x86.X86_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
               for o in i.operands):
            assert i.disp_offset + 4 == i.size
            dest = i.address + i.size + i.disp
            raw = raw[:-4]
        result.append((raw, dest))
        if log:
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str,
                  "=> " + hex(dest) + " RELATIVE " + hex(relative[dest]) if dest else "-")
    assert i.address + i.size == ends[v]
    return result


prior.check_body(body(prior.START))
prior.check_helper_body(body(prior.HSTART))
for a, b, size in [(0x2891f50, 0x5a01110, 507), (prior.TWIN, prior.START, 672)]:
    assert len(body(a)) == len(body(b)) == size
    print("twins", hex(a), hex(ends[a]), sha(body(a)), hex(b), hex(ends[b]), sha(body(b)))
    expected = canonical(b, body(b), True)
    assert canonical(a, body(a)) == expected
    for offset in (6, size-1):
        bad = bytearray(body(a))
        bad[offset] ^= 1
        assert canonical(a, bad) != expected
print("entry", hex(prior.HSTART), hex(ends[prior.HSTART]), sha(body(prior.HSTART)))
for va in (0x2891e00, 0x5a00e70, 0x2891cb0, 0x5a00fc0):
    print("caller", hex(va), hex(ends[va]), sha(body(va)))
    for i in md.disasm(body(va), va):
        if i.mnemonic == "call" or 0x108 <= i.address-va < 0x138:
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)

MAX = 2**64 - 1
prices = [0, 1, 3, MAX, 2**53+1, 2**64-2048]
prices.extend(10**k+j for k in range(5, 20) for j in (-1, 0, 1))
diffs = [0., 0.125, -0.5, 1., math.inf, math.nan, sys.float_info.max]
inputs, expected = [], []
for mode, count in [("perp", 7), ("spot", 256), ("fixed", 1)]:
    for d in range(count):
        def step(x):
            if mode == "perp":
                return min(prior.cascade_transcribed(x), 10**d)
            _, override = prior.helper_model(0, 1, 1, int(mode == "fixed"), 1)
            return prior.subject_model(override, x, 1, 0, 2, 0, d)[1]

        for px in prices:
            for diff in diffs:
                for flag in (0, 1):
                    bits, = struct.unpack("<Q", struct.pack("<d", diff))
                    inputs.append(f"{mode} {d} {px} {bits} {flag}\n")
                    y = float(px) * (1 + (-diff if flag else diff))
                    # Use exact binary64 ratios for nearest, ties away from zero.
                    n, den = y.as_integer_ratio() if math.isfinite(y) else (0, 1)
                    raw = min(MAX, max(1, (2*n+den)//(2*den)))
                    unit = step(raw)
                    floor = raw - raw % unit
                    result = min(MAX, max(1, floor + flag*unit))
                    expected.append(f"{step(px)} {result}\n")

with tempfile.TemporaryDirectory(dir="work") as td:
    root = Path(td)
    subprocess.run(["cargo", "build", "--offline", "--locked", "--release",
                    "--manifest-path", "src/node115-assets/Cargo.toml", "--target-dir", td], check=True)
    subprocess.run(["rustc", "--edition=2024", "-O", packet / "probe.rs", "-L",
                    f"dependency={root}/release/deps", "--extern",
                    f"node115_assets={root}/release/libnode115_assets.rlib",
                    "-o", root / "probe"], check=True)
    fixtures = "".join(inputs).encode()
    actual = subprocess.check_output([root / "probe"], input=fixtures)
    for case, want, got in zip(inputs, expected, actual.decode().splitlines(True), strict=True):
        if want != got:
            raise ValueError((case, want, got))
    print("PASS cases", len(inputs), "input", sha(fixtures), "output", sha(actual),
          "twin_pairs=2 corruptions_rejected=4")
