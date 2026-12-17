"""Run from the repository root. Only independently built Rust runs natively."""
import hashlib
import random
import subprocess as sp
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, "tools")
import node_runtime_cli_validators_115 as elf

packet = Path(__file__).resolve().parent
crate = Path("src/node115-cli-validators")
img = elf.load()
print("RE-012 #115", elf.SHA)
bounds = elf.extents(img)
for va, end in [(0x561fcb0, 0x561fcb5), (0x5620100, 0x5620105),
                (0x56544b0, 0x56546c0), (0x56547d0, 0x5654913)]:
    print(hex(va), hex(bounds[va]), img.read(va, end-va).hex())
    assert bounds[va] == end
for name, (va, size) in elf.MSG.items():
    print(name, hex(va), img.read(va, size))
for path in [crate / "src/lib.rs", crate / "Cargo.lock", Path(elf.__file__)]:
    print(path.name, hashlib.sha256(path.read_bytes()).hexdigest())

def oracle(kind, data, patches=None):
    result = elf.call_callback(img, kind, data, patches=patches)[0]
    return b"ok" if result[0] == "ok" else result[3]

rows = []
for kind, cases, count in [("u64", elf.u64_cases, 6400), ("bool", elf.bool_cases, 1800)]:
    for data in cases(random.Random(115), count):
        rows.append((kind, data, oracle(kind, data)))
for v in range(256):
    data = b"9999999999999999999" + bytes([v])
    rows.append(("u64", data, oracle("u64", data)))
for kind, data, patch in [("u64", b"+1", {0x565450c: 0x2c}),
                          ("bool", b"true", {0x56547f9: 0x73})]:
    bad = oracle(kind, data, patch)
    assert bad != oracle(kind, data)
    print("detected", kind, data, hex(next(iter(patch))), bad)

inputs = "".join(f"{k} {d.hex()}\n" for k,d,_ in rows).encode()
expected = b"".join(r + b"\n" for _,_,r in rows)
for k,d,r in rows[:17] + rows[6400:6405] + [rows[-208], rows[-136]]:
    print(k, d, r)
for cmd in [["rustc","-V"],["cargo","-V"],["python3","-V"]]:
    print(sp.check_output(cmd).decode().strip())
for _ in range(2):
    with tempfile.TemporaryDirectory() as tmp:
        sp.run(["cargo","build","-q","--locked","--offline","--release","--manifest-path",
                crate / "Cargo.toml","--target-dir",tmp], check=True)
        lib = Path(tmp)/"release"
        exe = Path(tmp)/"probe"
        sp.run(["rustc","--edition=2021","-O", packet/"probe.rs","-L",lib/"deps",
                "--extern",f"node115_cli_validators={lib}/libnode115_cli_validators.rlib",
                "-o",exe], check=True)
        actual = sp.check_output([exe], input=inputs)
        assert actual == expected
        print("rows",len(rows),"mismatches 0", "output_sha256",hashlib.sha256(actual).hexdigest())
