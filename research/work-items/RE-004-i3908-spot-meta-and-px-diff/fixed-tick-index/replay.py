"""Static node #115 fixed-tick lookup comparison. Run from repository root."""
import hashlib
from pathlib import Path
import subprocess as sp
import sys
import tempfile

import capstone

sys.path[:0] = ["tools", "research/work-items/RE-014-u64-key-hash-115"]
import native
from fde_extents import fde_extents

if not __debug__:
    raise SystemExit("requires assertions")
packet = Path(__file__).resolve().parent
crate = Path("src/node115-assets")
sha = lambda b: hashlib.sha256(b).hexdigest()


def check():
    data = native.TARGET.read_bytes()
    assert sha(data) == native.SHA
    print("RE-004 #115", sha(data), sys.version.split()[0], capstone.__version__)
    for cmd in ["cargo", "rustc"]:
        print(sp.check_output([cmd, "--version"], text=True).strip())
    ends = {f["start"]: f["end"] for f in fde_extents(data)[1] if f["section"] == ".text"}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for va, digest in {
        0x3d1a200: "9395df48861467621f8b8e949f38789fd4124c59546a130b9bc52cee0850ec9e",
        0x3ed2180: "c4d4c76f269e308e1734203d35e0cfc20e8df8541b19673cdc9f2c28f6fb7cef",
        0x45927a0: "46001f65ce48b616e874560625e13f23d66afeb8acc11f10e0b26be987353ea3",
        0x47172c0: "3ab9c627e5c5e740530a61aa5514067dd3dbccfcdb54b76e8fd1eb087ac9eb69",
    }.items():
        body = data[va-4096:ends[va]-4096]
        assert sha(body) == digest
        assert sha(body[:-1]+bytes([body[-1]^1])) != digest
        print(hex(va), hex(ends[va]), digest)
        for ins in md.disasm(body, va):
            if va in (0x3d1a200, 0x3ed2180) or ins.mnemonic == "call":
                print(hex(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str or "-")
        assert ins.address + ins.size == ends[va]


def oracle(h, token, rows, slots, ctrl):
    if len(rows) < 2:
        return str(int(token in rows))
    n = len(slots)
    if n == 0 or n & (n-1):
        return "invalid"
    for group in range(max(1, n//16)):
        pos = (h + 8*group*(group+1)) % n
        block = ctrl[pos:pos+16]
        if len(block) != 16:
            return "invalid"
        bits = sum(1 << i for i, c in enumerate(block) if c == h >> 57)
        while bits:
            lane = (bits & -bits).bit_length()-1
            idx = slots[(pos+lane) % n]
            if idx >= len(rows):
                return f"bounds {idx} {len(rows)}"
            if rows[idx] == token:
                return "1"
            bits &= bits - 1
        if 255 in block:
            return "0"
    return "invalid"


def cases():
    im = native.Image()
    try:
        for seeds_token in native.stimuli()[::13]:
            h, _ = native.evaluate(im, seeds_token)
            k = seeds_token[2]
            for rows in ([], [k], [k^1]):
                yield seeds_token, h, rows, [], []
            rows = [k^1, k]
            for n in (4, 16, 32, 64, 128):
                for mode in range(9):
                    slots = [0]*n
                    ctrl = [128]*n
                    pos = h % n
                    last = (pos + (8*(n//16-1)*(n//16) if n >= 16 else 0)) % n
                    hit = (last + min(n, 16)-1) % n
                    ctrl[last] = ctrl[hit] = h >> 57
                    slots[hit] = 1
                    if mode == 1:
                        slots[last] = 2
                    if mode in (2, 8):
                        slots[hit] = 0
                    if mode == 3:
                        ctrl[hit] ^= 1
                    if mode == 4:
                        ctrl[(pos+1) % n] = 255
                    if mode == 5:
                        slots[hit] = 2**64-1
                    if mode not in (6, 8):
                        ctrl[(last+2) % n] = 255
                    ctrl += [255]*max(0, 16-n) + ctrl[:16]
                    if mode == 7:
                        ctrl = ctrl[:pos+15]
                    yield seeds_token, h, rows, slots, ctrl
            yield seeds_token, h, rows, [0]*3, [0]*19
    finally:
        im.close()


def compare(source, fixtures):
    inputs, expected = [], []
    for triple, h, rows, slots, ctrl in fixtures:
        inputs.append(" ".join(map(str, [*triple, len(rows), *rows, len(slots), *slots, *ctrl])))
        expected.append(oracle(h, triple[2], rows, slots, ctrl))
    stream = ("\n".join(inputs)+"\n").encode()
    with tempfile.TemporaryDirectory(dir="work") as td:
        sp.run(["cargo", "build", "--locked", "--release", "--offline", "--quiet",
                "--manifest-path", crate/"Cargo.toml", "--target-dir", td], check=True)
        out = Path(td)/"release"
        sp.run(["rustc", "--edition=2024", "-O", source, "-L", f"dependency={out}/deps",
                "--extern", f"node115_assets={out}/libnode115_assets.rlib", "-o", out/"probe"], check=True)
        result = sp.check_output([out/"probe"], input=stream)
        assert result.decode().splitlines() == expected
        print("input/output sha256", sha(stream), sha(result))
        print("matched", len(expected), {v:expected.count(v) for v in sorted(set(expected))})


if __name__ == "__main__":
    check()
    compare(packet/"probe.rs", cases())
