"""RE-012 #3921. Static ELF records and independent synthetic comparison."""
from collections import Counter
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import pack, unpack_from
from subprocess import check_output as run
from tempfile import TemporaryDirectory

here = Path(__file__).resolve().parent
src = Path("src/node115-position-integer")
risk = Path("src/node115-risk-candidate-scan")
node = Path("artifacts/node/115/hl-node")
elf = node.read_bytes()
digest = sha256(elf).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3921 node115", digest)
for tool in ("rustc", "python3", "objdump", "readelf"):
    print(run([tool, "--version"]).decode().splitlines()[0])


def records(extents, slots, ranges):
    frames = run(["readelf", "-wf", node]).decode().splitlines()
    for start, end in extents:
        print(next(l for l in frames if f"pc={start:016x}..{end:016x}" in l))
    rel = run(["readelf", "-rW", node]).decode().splitlines()
    for addr, dest in slots:
        print(next(l for l in rel if l.startswith(f"{addr:016x} ") and
                   l.split()[-2:] == ["R_X86_64_RELATIVE", f"{dest:x}"]))
    for lo, hi in ranges:
        text = run(["objdump", "-dw", "-Mintel", f"--start-address={lo}",
                    f"--stop-address={hi}", node]).decode()
        for line in text.splitlines():
            if ":\t" in line:
                print(line.split(" <")[0].rstrip())


def table(addr, n):
    print(hex(addr), n, sha256(elf[addr:addr+8*n]).hexdigest())
    return unpack_from(f"<{n}d", elf, addr)


powers = table(0x6426a0, 256)
direction = table(0x455200, 2)
unit, = table(0x4599a0, 1)
limit, = table(0x459128, 1)
one, = table(0x4592b0, 1)
S = 1 << 63


def sat(x):
    return max(-S, min(S-1, x))


def bits(x):
    return int.from_bytes(pack("<d", x), "little")


def oracle(q, m, word, helper, k, group, length, rows):
    held = q*m
    amount = abs(held)
    eligible = [r for r in rows if r[0] <= amount]
    if not eligible:
        return "NoIncludedRow"
    _, off, b = eligible[-1]
    if not b:
        return "ZeroScale"
    adj = max(0, amount//(b+b) - (off % (2*S)))
    base = sat(sat(helper+word)+adj)
    if group != 1:
        return "Group"
    if length <= 1:
        return "Index"
    n = abs(q)/powers[k]
    for i, (low, x, scale) in enumerate(rows):
        if x < 0:
            return "NegativeWord"
        if scale == 0:
            continue
        den = (one/(scale+scale)-direction[int(q <= 0)])*n
        value = (float(sat(sat(base+x)-held))/unit)/den
        if 0 < value <= limit and n*value >= low/unit:
            if i+1 == len(rows) or n*value <= rows[i+1][0]/unit:
                return str(bits(value))
    return "miss"


deps = {"selection": src/"selection.rs", "asset": src/"asset.rs",
        "node115_margin_range": Path("src/node115-margin-range/src/lib.rs"),
        "margin_leaf_a": Path("src/node115-margin-range/margin-leaf-a/src/lib.rs"),
        "node115_risk_candidate_scan": risk/"lib.rs"}


def compare(packet, unit, deps, inputs, expected, controls):
    data = "".join(inputs).encode()
    print(len(inputs), sha256(data).hexdigest(), sha256(str(expected).encode()).hexdigest())
    for f in [*deps.values(), risk/"base.rs", risk/"tree.rs", risk/"rows.rs", unit, packet/"driver.rs"]:
        print(f.name if f.is_absolute() else f, sha256(f.read_bytes()).hexdigest())
    with TemporaryDirectory() as tmp:
        out = Path(tmp)
        for opt in ("0", "3"):
            args = ["rustc", "--edition=2021", "-Copt-level="+opt, "-L", tmp]
            for name, f in deps.items():
                lib = out/f"lib{name}.rlib"
                run(args+["--crate-type=rlib", "--crate-name", name, f, "-o", lib])
                args += ["--extern", f"{name}={lib}"]
            for old, new in [("", "")]+(controls if opt == "3" else []):
                code = unit.read_text(encoding="utf-8")
                assert not old or code.count(old) == 1, old
                file = out/unit.name
                file.write_text(code.replace(old, new), encoding="utf-8")
                lib = out/f"lib{unit.stem}.rlib"
                run(args+["--crate-type=rlib", file, "-o", lib])
                run(args+["--extern", f"{unit.stem}={lib}", packet/"driver.rs", "-o", out/"driver"])
                actual = run([out/"driver"], input=data).decode().splitlines()
                diff = sum(x != y for x, y in zip(actual, expected, strict=True))
                print(opt, repr(old), repr(new), "mismatches", diff)
                assert bool(diff) == bool(old)


if __name__ == "__main__":
    records([(0x2f063f0,0x2f06b22),(0x2ee49a0,0x2ee54e3),(0x38b54b0,0x38b55f3)],
            [(0x64e7f28,0x2f063f0),(0x64e6dc0,0x3c43150),(0x64e8ba8,0x38b54b0),
             (0x64e8bb0,0x3beb700)],
            [(0x2c80121,0x2c8014b),(0x2f063f0,0x2f06504),(0x2f065c1,0x2f068e7),
             (0x2f0699d,0x2f069e7),(0x2f06acf,0x2f06ad9),(0x38b54b0,0x38b55f3)])
    inputs, expected = [], []
    for (q,m), word, helper, k, (group,length), head, rows in product(
            [(2,400000),(-3,400000),(1,0),(-S,1),(1,S-1),(1,2**32)],
            [0,-700000], [-S,0,500000,S-1], [0,6,7,255],
            [(1,2),(0,1),(1,1)], range(4),
            [[],[(1,0,1)],[(0,-1,2)],[(0,0,0)],[(0,0,1)],
             [(0,2000000,2),(800000,1,3),(1200000,3,255)],
             [(0,0,2),(800000,0,0)],[(0,0,3),(1000000,-1,2)],
             [(0,0,2),(800000,1,4),(800000,2,1)]]):
        slots = [(0,-9,0)]*4
        for i,row in enumerate(rows):
            slots[(head+i)%4] = row
        args = [q,m,word,helper,k,group,length]
        inputs.append(" ".join(map(str,args+[head,len(rows)]+[v for r in slots for v in r]))+"\n")
        expected.append(oracle(*args,rows))
    print(Counter("hit" if v.isdigit() else v for v in expected))
    compare(here,src/"grouped_scan.rs",deps,inputs,expected,[
        ("through(amount)", "through(amount.saturating_sub(1))"),
        ("last.offset", "0"), ("helper, word,", "helper, 0,"),
        ("base, held,", "base, held.wrapping_abs(),"),
        ("[29]", "[28]"), ("position.group !=", "position.group =="),
        ("get(position.index)", "get(0)"), ("head, live).ok_or", "0, live).ok_or")])
