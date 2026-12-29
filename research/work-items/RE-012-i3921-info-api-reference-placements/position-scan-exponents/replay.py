"""Static ELF data and branch comparison. Run from repository root."""
import pathlib
import struct
import sys
import tempfile
import subprocess

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "position-scan-base"))
from replay import inspect_target, target, src, run, sha

inspect_target([
    (0x2f0678b, 0x2f067bf, "88d87eba53ffbc369bc110965193632166ade52e8cadb5d2c5e948e0d51ca46a", 0x2f067a6),
    (0x2f06810, 0x2f06863, "63f435aabf28d9a475ae336770a6492e83ec2024d7020f3c41f7edbb3a82d076", 0x2f0685d),
])
data = target.read_bytes()
table = data[0x6426a0:0x642ea0]
assert sha(table) == "c52e69e38a80111925c9dceceeb51ea0820b66a8619b1dc946a63449dbd70e09"
bad = bytearray(table)
bad[200] ^= 1
assert sha(bad) != sha(table)
print("VA 0x6426a0", sha(table), "mutation at index 25 rejected")
powers = struct.unpack("<256d", table)
print("one-round decimal mismatches", sum(x != float(10**i) for i,x in enumerate(powers)))
for addr, expected in [(0x4592b0, 1.), (0x4599a0, 1e6), (0x459128, 1e15)]:
    assert struct.unpack_from("<d", data, addr)[0] == expected
    print(hex(addr), data[addr:addr+8].hex(), expected)
# With tag/lower/held/word zero and divisor byte 1, the lower check
# always succeeds for accepted positive finite candidates.
cases = []
for d,power in enumerate(powers):
    for q in (1, 100, 1 << 62, -(1 << 63)):
        for b in (-1000000, -1, 1, 1000000):
            x = (b / 1e6) / ((0.5 - (1 if q > 0 else -1)) * (abs(q) / power))
            cases.append(str(struct.unpack("<Q",struct.pack("<d",x))[0]) if 0 < x <= 1e15 else "-")
driver = """
fn main() {
    let r = Row {tag:0, upper:0, lower:0, word_10:0, byte_18:1};
    for d in 0..=255u8 {
        SCALE
        for q in [1, 100, 1i64 << 62, i64::MIN] {
            for b in [-1000000,-1,1,1000000] {
                match scan(&[r],b,0,q,d) {
                    Ok(Some(x)) => println!("{}",x.to_bits()),
                    Ok(None) => println!("-"),
                    Err(_) => println!("stop"),
                }
            }
        }
    }
}
"""
base = "053892b4386addebffa9fdd7dd5755eede988c23"
with tempfile.TemporaryDirectory(dir="work") as tmp:
    root = pathlib.Path(tmp)
    for old in [True, False]:
        for f in ["lib.rs", "base.rs"]:
            contents = run("git","show",f"{base}:{src/f}") if old else (src/f).read_text(encoding="utf-8")
            print("baseline" if old else "fixed", f, sha(contents.encode()))
            (root/f).write_text(contents, encoding="utf-8")
        with (root/"lib.rs").open("a") as out:
            out.write(driver.replace("SCALE", "" if old else 'println!("s{}",POWERS[d as usize].to_bits());'))
        for opt in ["0","3"]:
            exe = root/"check"
            subprocess.run(["rustc","--edition=2021","-C","opt-level="+opt,root/"lib.rs","-o",exe],check=True)
            lines = run(exe).splitlines()
            scales = b"".join(struct.pack("<Q",int(v[1:])) for v in lines if v.startswith("s") and v != "stop")
            got = [v for v in lines if not v.startswith("s") or v == "stop"]
            assert len(got) == len(cases)
            errors = sum(a != b for a,b in zip(cases,got))
            print("opt",opt,"mismatches",errors,"of",len(got),"results",sha("\n".join(got).encode()))
            assert errors == (3744 if old else 0)
            if not old:
                assert scales == table
                print("raw table identical",len(scales),"bytes",sha(scales))
