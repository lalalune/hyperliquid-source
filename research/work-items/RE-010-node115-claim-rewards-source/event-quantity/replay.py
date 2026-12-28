"""Offline from project root. Only execute the independently compiled driver."""
import hashlib
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone

sys.path.insert(0, "tools")
from x86_115 import load_image, SHA256

assert __debug__ and SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = load_image()
print(SHA256, sys.version.split()[0], capstone.__version__)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True


def read(va, size):
    off = image.offset(va)
    return image.blob[off:off + size]


def decode(start, end, ranges):
    assert image.exact_fde(start) == (start, end)
    raw = read(start, end - start)
    print(hex(start), hex(end), hashlib.sha256(raw).hexdigest())
    items = {}
    for i in decoder.disasm(raw, start):
        items[i.address] = i
        if any(a <= i.address < b for a, b in ranges):
            print(f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    assert i.address + i.size == end
    return items


def rip(i):
    return i.address + i.size + i.disp


ins = decode(0x54e3030, 0x54e3736, [(0x54e30e0, 0x54e30ec), (0x54e3428, 0x54e35bc)])
for va, dest in [(0x54e3511, 0x421b2e0), (0x54e359d, 0x51fb310)]:
    slot = rip(ins[va])
    assert image.relative()[slot] == dest
    print(hex(slot), hex(dest), hex(image.exact_fde(dest)[1]))

table, unpack, bias = (rip(ins[a]) for a in (0x54e34ed, 0x54e351d, 0x54e3524))
assert table == 0x7cab68 and ins[0x54e34e8].disp == 0x49
assert ins[0x54e3538].mnemonic == "divsd"
for va, size in [(table, 2048), (unpack, 16), (bias, 16)]:
    print(hex(va), read(va, size).hex())
hi = struct.unpack("<II", read(unpack, 8))
base = struct.unpack("<dd", read(bias, 16))
pack = struct.Struct("<d").pack
amounts = [0, 1, 10**8, 2**32-1, 2**32, 2**64-1]
for bit in (53, 54, 62, 63):
    amounts.extend(2**bit + j for j in (-1, 1, 2, 3, 1024, 1025))


def oracle(num, scale):
    lanes = struct.unpack("<dd", struct.pack("<IIII", num & 0xffffffff, hi[0], num >> 32, hi[1]))
    return pack(((lanes[1] - base[1]) + (lanes[0] - base[0])) / scale)


with tempfile.TemporaryDirectory() as tmp:
    src = Path(tmp) / "probe.rs"
    binary = src.with_suffix("")
    lib = Path("src/node115-claim-rewards/lib.rs").resolve()
    src.write_text(f'#[path="{lib}"] mod rewards;\n' + """
use rewards::*;
use std::io::Write;
fn main() {
    let mut out = std::io::stdout().lock();
    for width in 0..=255 {
        let meta = [Metadata { width, decimals: 1 }; 2];
        for amount in AMOUNTS {
            out.write_all(&event_quantity((1, amount), &meta).unwrap().to_le_bytes()).unwrap();
        }
    }
}
""".replace("AMOUNTS", str(amounts)), encoding="utf-8")
    subprocess.run(["rustc", "--edition=2024", "-Awarnings", "-O", src, "-o", binary], check=True)
    output = subprocess.check_output([binary])
    compiled = binary.read_bytes()
    scales = read(table, 2048)
    assert compiled.count(scales) == 1
    print("compiled contiguous scale bytes equal", len(scales), hashlib.sha256(scales).hexdigest())
    mismatches = wrong_scale = reciprocal = 0
    for k, (scale,) in enumerate(struct.iter_unpack("<d", scales)):
        for j, n in enumerate(amounts):
            offset = (k * len(amounts) + j) * 8
            expected = oracle(n, scale)
            mismatches += expected != output[offset:offset+8]
            wrong_scale += expected != oracle(n, float(10**k))
            reciprocal += expected != pack(float(n) * (1.0 / scale))
    print("cases", len(output)//8, "mismatches", mismatches,
          "single-round scale differences", wrong_scale, "reciprocal differences", reciprocal)
    assert len(output) == 2048 * len(amounts) and not mismatches and wrong_scale and reciprocal
