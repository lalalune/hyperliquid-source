"""Direct callers (E8/E9) and relocated slots of the functions of this packet. Static byte scan; needs no build.
A byte pattern can also occur inside another instruction, so every hit is checked to lie in an FDE and is listed with its site."""
import bisect, struct
import verify as v

WANT = [0x23703e0, 0x2350ba0, 0x235ed60, 0x29debe0, 0x2b80e80]
node = v.Node()
starts = sorted(node.fde)
for va, size, off in node.seg:
    code = node.d[off:off + size]
    for op in (0xe8, 0xe9):
        i = code.find(bytes([op]))
        while 0 <= i <= len(code) - 5:
            to = va + i + 5 + struct.unpack_from("<i", code, i + 1)[0]
            if to in WANT:
                f = starts[bisect.bisect_right(starts, va + i) - 1]
                if va + i < f + node.extent(f):
                    print(hex(to), "from", hex(va + i), "in", hex(f), "call" if op == 0xe8 else "jump")
            i = code.find(bytes([op]), i + 1)
for slot, to in sorted((s, t) for s, t in node.rel.items() if t in WANT):
    print(hex(to), "slot", hex(slot))
