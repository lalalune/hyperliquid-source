"""Static comparison of both low-bit tests through Vec and formatter commits."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from census import Image, SHA, VA, NAMES, arms, bindings, caller, decode, digest, epoch, trace

if not __debug__:
    raise RuntimeError("assertions required")

sites = [(253, 0x54, 2071), (583, 0x55, 2137)]
ranges = [(a, n) for load, _, cold in sites for a, n in
          [(load, 5), (load+81, 94), (cold, 66)]]


def verify(body, base, refs):
    code = {i.address: i for i in decode(body)}
    fields = {r["offset"]: r for r in refs}
    for load, field, cold in sites:
        p = load

        def take(op):
            nonlocal p
            i = code[p]
            print(hex(base+p), p, i.bytes.hex(), i.mnemonic, i.op_str)
            assert i.mnemonic == op
            p += i.size
            return i.op_str

        def expect(op, args):
            assert take(op) == args

        expect("movzx", f"ebp, byte ptr [r13 + {field:#x}]")
        # Six-key replay separately checks the intervening key and separator.
        start = p+76
        assert all("bp" not in i.op_str for a, i in code.items() if p <= a < start)
        key_reserve = 1825 if load == 253 else 1972
        assert all("bp" not in i.op_str for a, i in code.items() if key_reserve <= a < key_reserve+33)
        p = start
        expect("mov", "r14, qword ptr [rbx]")
        mask = int(take("test").removeprefix("bpl, "), 0)
        zero = int(take("je"), 16)
        paths = {}
        for bit in (1, 0):
            if not bit:
                assert p == zero
            expect("mov", "rax, qword ptr [r14]")
            expect("mov", "rsi, qword ptr [r14 + 0x10]")
            expect("sub", "rax, rsi")
            limit = int(take("cmp").removeprefix("rax, "), 0)
            reserve = int(take("jbe"), 16)
            resume = p
            expect("mov", "rax, qword ptr [r14 + 8]")
            stores = []
            if not bit:
                tail = int(take("mov").removeprefix("byte ptr [rax + rsi + 4], "), 0)
                stores.append((4, bytes([tail])))
            word = int(take("mov").removeprefix("dword ptr [rax + rsi], "), 0)
            stores.append((0, word.to_bytes(4, "little")))
            delta = int(take("add").removeprefix("rsi, "), 0)
            if bit:
                join = int(take("jmp"), 16)
            else:
                assert p == join
            saved = p
            p = reserve
            assert p == cold+33*(1-bit)
            size = int(take("mov").removeprefix("edx, "), 0)
            expect("mov", "ecx, 1")
            expect("mov", "r8d, 1")
            expect("mov", "rdi, r14")
            take("call")
            ref = fields[p-4]
            print(ref)
            assert ref["helper"] == "do_reserve_and_handle"
            expect("mov", "rsi, qword ptr [r14 + 0x10]")
            expect("jmp", hex(resume))
            assert p == reserve+33
            p = saved
            paths[bit] = limit, size, delta, stores
        expect("mov", "qword ptr [r14 + 0x10], rsi")
        expect("mov", "byte ptr [rbx + 0x20], 1")
        assert p == start+94
        growth = 0
        for value in range(256):
            expected = b"true" if value % 2 else b"false"
            limit, size, delta, stores = paths[int(bool(value & mask))]
            for spare in range(7):
                grow = spare <= limit
                growth += grow
                assert grow == (spare < len(expected))
                buf = bytearray(b"prefix"+b"!"*(size if grow else spare))
                for off, data in stores:
                    assert 6+off+len(data) <= len(buf)
                    buf[6+off:6+off+len(data)] = data
                assert delta == len(expected) == size
                assert buf == b"prefix"+expected+b"!"*(len(buf)-6-delta)
        print("payload", field, "cases", 256*7, "reserve", growth)


def selected(b):
    return b"".join(b[a:a+n] for a, n in ranges)


def compare(body, base, refs, obj, rel):
    placed = bytearray(obj)
    destinations = {r["offset"]: int(r["destination"], 16) for r in refs}
    used = []
    for r in rel:
        k = r["offset"]
        if any(a <= k < a+n for a, n in ranges):
            assert (r["kind"], r["width"], r["addend"]) == (4, 4, -4)
            placed[k:k+4] = (destinations[k]-base-k-4).to_bytes(4, "little", signed=True)
            used.append(k)
    assert used == [2091, 2124, 2157, 2190]
    assert selected(placed) == selected(body)
    bad = bytearray(body)
    for a, n in ranges:
        for k in range(a, a+n):
            for bit in range(8):
                bad[k] ^= 1 << bit
                assert selected(placed) != selected(bad)
                bad[k] ^= 1 << bit
    print("placed", len(selected(body)), "bit controls", 8*len(selected(body)))


node = Image(Path("artifacts/node/115/hl-node"), SHA)
target = node.body(VA)
print(SHA, node.frames[VA], digest(target), caller(node, VA, True))
assert len(sys.argv) == 3 and Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
for index, folder in enumerate(sys.argv[1:]):
    im, base, symbol, obj, rel = epoch.candidate(Path(folder)/"ordinary", NAMES[0])
    body = im.body(base)
    assert arms.compare(obj, body, rel)["relocation_qualified"]
    trace(target, body)
    left = bindings(node, VA, rel, True)
    right = bindings(im, base, rel, False, left)
    print(symbol, im.frames[base], digest(body), digest(obj))
    if index:
        assert previous == (obj, body, rel)
        continue
    previous = obj, body, rel
    for data, addr, rows in [(target, VA, left), (body, base, right)]:
        verify(data, addr, rows)
        compare(data, addr, rows, obj, rel)
    diffs = [k for a, n in ranges for k in range(a, a+n) if target[k] != body[k]]
    print("raw", len(selected(body))-len(diffs), "of", len(selected(body)), "differences", diffs)
print("PASS")
