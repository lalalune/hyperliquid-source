"""RE-005 static comparison of the asset slice and u32 guard."""
from pathlib import Path
import sys
import struct
import capstone as cs

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from census import Image, SHA, digest

if not __debug__:
    raise RuntimeError("assertions required")
print(SHA, sys.version.split()[0], cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
parent, digits = 0x46d4190, 0x46ef430
node = Image(Path("artifacts/node/115/hl-node"), SHA)


def inspect(im, p, d, verbose):
    body = im.body(d)
    assert len(body) == 321
    assert len(im.body(p)) == (2667 if im is node else 2670)
    for addr in (p, d):
        print(hex(addr), hex(im.frames[addr]["end"]), hex(im.frames[addr]["fde"]),
              digest(im.body(addr)))
    assert im.unwind(d) == node.unwind(digits)
    refs = []
    for start, buf in [(p+101, im.read(p+101, 152)), (d, body)]:
        code = list(md.disasm(buf, start))
        assert sum(i.size for i in code) == len(buf)
        for i in code:
            if verbose:
                print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
            if i.address == p+191:
                assert i.mnemonic == "call" and i.operands[0].imm == d
            if i.address == p+105:
                assert im.read(i.address+i.size+i.disp, 5) == b"asset"
            if start == d and i.disp_size == 4 and "rip" in i.op_str:
                dest = i.address+i.size+i.disp
                refs.append((i.address-d+i.disp_offset, dest))
    assert len(refs) == 7
    for off, dest in refs[:3]:
        table = im.read(dest, 200)
        assert table == b"".join(f"{x:02}".encode() for x in range(100))
        print("pairs", off, hex(dest), digest(table))
    for off, dest in refs[3:]:
        a = im.relative[dest]
        if off in (refs[3][0], refs[5][0]):
            n, line, col = struct.unpack("<QII", im.read(dest+8, 16))
            path = im.read(a, n)
            assert path.endswith(b"src/lib.rs")
            print("location", off, hex(dest), digest(path), line, col)
        else:
            print("panic", off, hex(dest), hex(a), digest(im.body(a)))
    return body, [off for off, _ in refs]


target, offsets = inspect(node, parent, digits, True)
assert digest(target) == "9217a30be0ab0dd9036f7bae25d34fccffa8f14130a6af511b070eac534c4bd4"
mask = {k for off in offsets for k in range(off, off+4)}
assert len(mask) == 28


def compare(body):
    diff = [i for i in range(321) if target[i] != body[i]]
    assert [i for i in diff if i not in mask] == [276, 277]
    assert body[273:279].hex() == "4883f80b7310"
    assert target[273:279].hex() == "4883f80a7710"
    print("raw", 321-len(diff), "of 321", diff, "outside RIP 291/293")


assert len(sys.argv) == 3
assert Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
builds = []
for arg in sys.argv[1:]:
    im = Image(Path(arg) / "ordinary/tagged_arm_rmp")
    syms = list(im.elf.get_section_by_name(".symtab").iter_symbols())
    p, = [s["st_value"] for s in syms if "TrailingStopOrderAction" in s.name and "serialize" in s.name]
    d, = [s["st_value"] for s in syms if "3ser6digits17h" in s.name]
    body, fields = inspect(im, p, d, False)
    assert fields == offsets
    print("linked", body.hex())
    compare(body)
    builds.append(body)
assert builds[0] == builds[1]

# Unsigned JA after cmp 10 and JAE after cmp 11 partition every u64 alike.
for cursor in (0, 9, 10, 11, 12, 2**63, 2**64-1):
    print("cursor", cursor, cursor > 10, cursor >= 11)
    assert (cursor > 10) == (cursor >= 11)
for k in (6, 276, 277, 278, 285):
    bad = bytearray(body)
    bad[k] ^= 1
    try:
        compare(bad)
    except AssertionError:
        print("rejected", k)
    else:
        raise AssertionError(k)

# Prove floor(x/10000) for all u32. The multiply cannot wrap in u64.
m = int.from_bytes(target[24:28], "little")
scale = 1 << target[71]
limit = (1 << 32)-1
assert m == 0xd1b71759 and scale == 1 << 45 and limit*m < 1 << 64
excess = m*10000-scale
assert 0 <= limit*excess < scale
print("reciprocal excess", excess, "max product error numerator", limit*excess, "<", scale)
for r in range(10000):
    assert ((r >> 2)*0x147b >> 17) == r//100
print("pair divisions 10000/10000")
for low, high, passes in [(0, 9999, 0), (10000, 99999999, 1),
                          (100000000, limit, 2)]:
    tails = set()
    for lead in range(low//10000**passes, high//10000**passes+1):
        n = 10-4*passes
        if lead > 99:
            n -= 2
            lead //= 100
        n -= 1 if lead < 10 else 2
        tails.add(n)
    assert min(tails) >= 0 and max(tails) < 10
    print("inclusive", low, high, "groups", passes, "cursor", sorted(tails))
