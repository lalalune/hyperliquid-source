"""Offline #115 instruction relations and independent Rust comparisons."""
from pathlib import Path
from hashlib import sha256
from subprocess import check_output as run
from tempfile import TemporaryDirectory
import itertools
import struct
import sys

packet = Path(__file__).parent
source = Path("src/node115-position-integer/margin.rs")
node = Path("artifacts/node/115/hl-node")
elf = node.read_bytes()
digest = lambda b: sha256(b).hexdigest()
assert digest(elf) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3921 node115", digest(elf), source, digest(source.read_bytes()))
print(sys.version.split()[0], run(["rustc", "-V"]).decode().strip())
print(run(["objdump", "--version"]).decode().splitlines()[0])
for flags, keys in [("-wf", ["pc=0000000002c7fd80..0000000002c80666",
                              "pc=0000000004524e40..0000000004524fb1",
                              "pc=0000000002f063f0..0000000002f06b22"]),
                    ("-rW", ["00000000064e4ea8 ", "00000000064e7f28 "])]:
    lines = run(["readelf", flags, node]).decode().splitlines()
    for key in keys:
        line, = [line for line in lines if key in line]
        print(line.strip())
for start, end in [(0x2371089,0x237108e),(0x23712df,0x23712e4),
                   (0x2c7fdef,0x2c7fe05),(0x2c7fe5f,0x2c7fe63),
                   (0x2c800df,0x2c8013b),(0x2c8018c,0x2c801cc),
                   (0x2c8056a,0x2c805c4),(0x2c8039e,0x2c803a4),
                   (0x2c8041e,0x2c80434),(0x2c8045d,0x2c80476),
                   (0x2c80499,0x2c804aa)]:
    asm = run(["objdump","-dw","-Mintel",f"--start-address={start}",
               f"--stop-address={end}",node]).decode()
    print("\n".join(l.split(" <")[0].rstrip() for l in asm.splitlines() if ":\t" in l))

def data(va, fmt):
    raw = elf[va:va+struct.calcsize(fmt)]
    print(hex(va), raw.hex())
    return struct.unpack(fmt,raw)

hi = data(0x451210,"<II")
bias = data(0x450170,"<dd")
scale = data(0x450e80,"<d")[0]
assert scale == 10**6 and bias == (2**52,2**84)
mask = 2**64-1
sign = 2**63
u32 = 2**32-1

def relation(product, tag, divisor, adjustment):
    # NEG and CMOVS, preserving the MIN word. DIV precedes both tag tests.
    raw = product & mask
    neg = -raw & mask
    mag = raw if neg & sign else neg
    if not divisor:
        return "div0"
    selected = mag // divisor
    diag = 0
    if tag == 1:
        rhs = adjustment & mask
        total = (raw + rhs) & mask
        if (raw ^ total) & (rhs ^ total) & sign:
            diag = 1
            total = sign ^ (mask if total & sign else 0)
        selected = 0 if total & sign else total
    # UNPCKLPS with two high dwords, SUBPD, horizontal ADDPD, DIVPD.
    lanes = struct.unpack("<dd", struct.pack("<IIII", selected & u32,
                                           hi[0], selected >> 32, hi[1]))
    value = ((lanes[1]-bias[1]) + (lanes[0]-bias[0])) / scale
    return f"{mag} {selected} {diag} " + struct.pack(">d",value).hex()

words = [-sign,-sign+1,-2**53-1,-2**32,-1,0,1,2**32-1,2**32,2**53+3,sign-1]
cases = list(itertools.product(words,[0,1,2,u32],[0,1,2,3,u32],words))
inputs = "".join(" ".join(map(str,c))+"\n" for c in cases).encode()
expected = [relation(*c) for c in cases]
print("cases",len(cases),"input",digest(inputs))
for c in [(-sign,0,1,0),(1,1,0,1),(sign-1,1,3,1),(-sign,1,1,-1),(-2**32,2,3,1)]:
    print(c,relation(*c))

def build(d, opt, change=None):
    src = source.read_text(encoding="utf-8")
    if change:
        assert src.count(change[0]) == 1
        src = src.replace(*change)
    (d/"margin.rs").write_text(src, encoding="utf-8")
    args = ["rustc","--edition=2021",f"-Copt-level={opt}"]
    run(args+["--crate-type=rlib","margin.rs"],cwd=d)
    run(args+[packet.resolve()/"driver.rs","--extern","margin=libmargin.rlib"],cwd=d)
    out = run([d/"driver"], input=inputs)
    rows = out.decode().splitlines()
    assert len(rows) == len(expected)
    bad = sum(a!=b for a,b in zip(rows,expected))
    print(opt,change,digest(out),"mismatches",bad)
    assert bool(bad) == bool(change)

with TemporaryDirectory() as tmp:
    for opt in (0,3):
        build(Path(tmp),opt)
    for pair in [("tag == 1","tag != 0"),("product.checked_add","product.checked_sub"),
                 ("bounded.max(0)","bounded"),("1_000_000.0","100_000.0"),
                 ("u64::from(divisor)","u64::from(divisor.max(1))")]:
        build(Path(tmp),3,pair)
