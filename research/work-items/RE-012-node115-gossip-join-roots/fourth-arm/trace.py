"""RE-012 #3927. Static initial-poll edges, ELF virtual addresses."""
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import unpack_from
from subprocess import check_output

node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = sha256(data).hexdigest()
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise ValueError(digest)
print("RE-012 #115", digest)
# File offsets for .rodata and the two .data.rel.ro descriptors.
for offset, size in [
    (0x603fc4, 4), (0x604a28, 4), (0x64459d0, 40), (0x605925, 10),
    (0x44ac48, 28), (0x60eb5d, 3), (0x43d024, 5), (0x44f615, 22),
    (0x44d722, 20), (0x43dde9, 19), (0x434739, 14), (0x92a85b, 27),
]:
    print(hex(offset), data[offset:offset+size])
ops = {}
for lo, hi in [
    (0x2adce40, 0x2adcf0c), (0x2add0e5, 0x2add17a),
    (0x2add8cc, 0x2add96f), (0x2adfcfd, 0x2adfd15),
    (0x2b41c4a, 0x2b41c84), (0x2b41dd3, 0x2b41e22),
    (0x2b421e6, 0x2b421f4), (0x5644feb, 0x564503c),
    (0x1500d3d, 0x1500ded),
    (0x2c7d60d, 0x2c7d64f), (0x2c7d696, 0x2c7d709),
    (0x16929e6, 0x1692a22), (0x25d3f62, 0x25d3f9f),
    (0x26a3642, 0x26a364c), (0x26a36c1, 0x26a36cb),
    (0x26a37d3, 0x26a3808), (0x26a38aa, 0x26a38c8),
    (0x25d3f31, 0x25d3f3c), (0x25d409d, 0x25d40b2),
    (0x25d4955, 0x25d49e5), (0x25d4a72, 0x25d4aaa),
]:
    raw = check_output(["objdump", "-d", "-Mintel", "--insn-width=12",
                        "--start-address="+hex(lo), "--stop-address="+hex(hi), node],
                       text=True)
    for line in raw.splitlines():
        if not line.startswith(" ") or ":\t" not in line:
            continue
        line = line.split(" <")[0].rstrip()
        print(line)
        addr, code, op = line.split("\t", 2)
        ops[int(addr[:-1], 16)] = (len(bytes.fromhex(code)), " ".join(op.split()))


def entry(base, index):
    return base + unpack_from("<i", data, base + 4*index)[0]


H = 1 << 63
start = entry(0x603fc4, 0)
landing = entry(0x604a1c, 3)
print("poll[0]", hex(start), "caller[3]", hex(landing))
if (start, landing) != (0x2adce92, 0x2b421e6):
    raise ValueError("dispatch")


def walk(code, regular, status, first, home_empty, path_empty):
    # Supply call results. Follow actual branch targets and fallthrough sizes.
    pc = start
    visits = []
    word = None
    mask = int(code[0x2adcef7][1].split(",")[1], 16)
    sentinel = int(code[0x2add110][1].split(",")[1], 16)
    zero = {
        0x2adcedc: regular == 0, 0x2adcef9: status & mask == 0,
        0x2add11d: first == sentinel, 0x2add12e: home_empty, 0x2add153: path_empty,
    }
    for _ in range(100):
        if pc in (0x2add8e6, 0x2add8cc):
            return pc, word, visits
        size, op = code[pc]
        if pc in (0x2adceef, 0x2add106):
            visits.append(pc)
        if pc == 0x2add160:
            word = int(op.split(",")[1], 16)
        if pc == 0x2add16a:
            word += int(op.split(",")[1], 16)
        if op.startswith("j"):
            kind, dest = op.split()
            if kind == "jmp" or (kind == "je") == zero[pc]:
                pc = int(dest, 16)
                continue
        pc += size
    raise ValueError("loop")


def verify(code):
    for regular, status, first, home, path in product(
            (0, 1), (0, 1, 2, 3), (0, H-1, H, H+1), (False, True), (False, True)):
        visits = [0x2adceef] if regular else []
        if regular and not status & 1:
            visits.append(0x2add106)
        ready = len(visits) == 2 and first != H
        expected = (0x2add8e6, None) if ready else (0x2add8cc, H+3)
        actual = walk(code, regular, status, first, home, path)
        if actual != (*expected, visits):
            raise ValueError(actual)


verify(ops)
print("128 branch combinations passed (synthetic helper returns)")
for inputs in [(0, 0, 0), (1, 1, 0), (1, 0, H), (1, 0, 0)]:
    pc, tag, calls = walk(ops, *inputs, False, False)
    print(tuple(map(hex, inputs)), list(map(hex, calls)), hex(pc), hex(tag) if tag else "continue")
for addr, old, new in [
    (0x2adcedc, "je ", "jne "), (0x2adcef9, "je ", "jne "),
    (0x2add11d, "jne ", "je "), (0x2add16a, "0x3", "0x1"),
    (0x2adcef7, "0x1", "0xff"), (0x2add110, "0000", "0001"),
]:
    n, op = ops[addr]
    replacement = op.replace(old, new, 1)
    try:
        verify({**ops, addr: (n, replacement)})
    except ValueError:
        print("rejected", hex(addr), replacement)
    else:
        raise ValueError("mutation survived")
