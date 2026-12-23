"""Static #115 differential test. Only the local Rust reconstruction runs natively."""
import hashlib
import subprocess
import sys

sys.path.insert(0, "tools")
import x86_115 as x

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
blob = x.BINARY.read_bytes()
assert hashlib.sha256(blob).hexdigest() == SHA
image = x.Image(blob)
M = (1 << 63) - 1
U = (1 << 64) - 1
L = -M - 1
sp = x.STACK_TOP - 4096
base = x.HEAP_BASE
entry = 0x5570660
assert image.fde(entry) == (entry, 0x5571e6f)
for site, caller in [(0x523d8a1, 0x523d6b0), (0x54d3f7a, 0x54cfa90)]:
    assert image.fde(site)[0] == caller
    assert x.decode(x.Machine(image).read_code, site).target == entry

# One divisor and scale per group. Rows are (signed size, signed value).
cases = [
    (17, 0, 5, []),
    (U, 0, L, [(0, 999)]),
    (U-1, 10, 3, [(3, 100), (0, 100), (-3, -100)]),
    (9, 3, -1, [(2, 10), (-2, -10), (1, -9), (-1, 9)]),
    (4, 0, M, [(1, M-1), (1, M), (-1, L), (L, 0), (M, 0), (M-1, 0)]),
    (3, 1, L, [(1, M), (-1, L), (2, 1), (-2, -1), (1, 0)]),
    (0, 1, M, [(-1, L), (1, L), (1, M), (-2, -1)]),
    (31, U, M, [(1, 2**53+1), (-1, -2**53-3), (2**32, M), (-2**32, L)]),
    (87, 7, 2, [(3, 4), (3, 5), (3, 7), (3, 8), (3, 9), (-3, -5), (-3, -4)]),
    (96, 0, 0, [(2**32-1, 2**32-1), (3, 2**32), (-2, L), (2, M)]),
]


def trace(case, patch=None):
    next_id, divisor, scale, rows = case
    m = x.Machine(image, patch)
    reg = m.regs
    put, get = m.memory.write, m.memory.read
    reg[x.RSP], reg[x.R13], reg[x.RBP] = sp, base, len(rows)
    put(base+0x38, 8, next_id)

    def walk(pc, stops):
        for _ in range(300):
            if pc in stops:
                return pc
            assert entry <= pc < 0x5571e6f
            ins = x.decode(m.read_code, pc)
            if pc == 0x5571002:
                assert reg[x.RDI] == 8 * len(rows)
                reg[x.RAX] = base+0x4000  # successful allocation
            elif pc in (0x55717cd, 0x5571800):
                report.append(pc)
            elif pc != 0x55714de:  # opaque constructor, preserve callee-saved regs
                pc = m.step(ins)
                continue
            pc += ins.size
        raise RuntimeError("slice did not terminate")

    walk(0x5570fe7, {0x55710bf})
    ptr = get(sp+0xc0, 8)
    assert get(sp+0xc8, 8) == len(rows)
    ids = [get(ptr+8*i, 8) for i in range(len(rows))]
    lines = [f"{get(base+0x38, 8)} {ids}"]
    put(sp+0x160, 8, divisor)
    put(sp+0x168, 8, scale)
    put(sp+0x38, 8, base+0x800)
    for i, (size, value) in enumerate(rows):
        report = []
        reg[x.RBP] = base+0x2000
        put(sp+0x18, 8, 24*i)
        addr = reg[x.RBP]+24*i
        for offset, word in enumerate((900+i, size, value)):
            put(addr+8*offset, 8, word)
        end = walk(0x557126c, {0x5571786, 0x55718db, 0x557152a})
        if end == 0x5571786:
            lines.append(f"{ids[i]} skip")
            continue
        price, qty = reg[x.RBX], reg[x.RBP]
        result = "limit" if end == 0x55718db else reg[x.R14]
        if end == 0x557152a:
            assert get(sp+0x198, 8) == 900+i and get(sp+0x1a0, 8) == price
        lines.append(f"{ids[i]} {get(sp+14, 1)} {price} {qty} {len(report)} {result}")
    return lines


def encode(case):
    start, div, scale, rows = case
    return " ".join(map(str, [start, len(rows)] + [
        n for size, value in rows for n in (size, value, div, scale)]))


data = "".join(encode(c)+"\n" for c in cases)
rust = subprocess.check_output([sys.argv[1]], input=data, text=True).splitlines()
print(SHA)
for case in cases:
    target = trace(case)
    print("input", encode(case))
    print(*target, sep="\n")
    assert target == rust[:len(target)], (target, rust[:len(target)])
    del rust[:len(target)]
assert not rust
print("equal groups", len(cases), "rows", sum(len(c[3]) for c in cases))
for pc, case in [(0x55713b5, cases[2]), (0x5571508, cases[4]), (0x5571072, cases[2])]:
    old = blob[image.offset(pc)]
    before = trace(case)
    after = trace(case, {pc: old ^ 1})
    i = next(i for i in range(len(before)) if before[i] != after[i])
    print("mutant", hex(pc), hex(old), "=>", hex(old ^ 1), before[i], "vs", after[i])
