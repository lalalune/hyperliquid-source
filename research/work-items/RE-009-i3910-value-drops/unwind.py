"""Rebuild FDE and LSDA placement from compiler objects and the two adjacent outside FDEs."""
from bisect import bisect_left
import struct

from scope import FDE, SUBJECTS, decode, require, word

ORDER = sorted(FDE.values())
HIDDEN = {FDE[a] for a in SUBJECTS}


def neighbor(get, p):
    require(p not in HIDDEN, "adjacent FDE belongs to another subject")
    frame = get(p, 21)
    require(frame[16] == 4, "neighbor augmentation")
    return p+4-word(frame, 4), p+17+word(frame, 17)


def uleb(b, i):
    result = shift = 0
    while i < len(b) and shift < 32:
        v = b[i]
        i += 1
        result |= (v & 127) << shift
        if v < 128:
            return result, i
        shift += 7
    raise ValueError("truncated or excessive ULEB128")


def table(b):
    require(b[:2] in (b"\xff\xff", b"\xff\x9b"), "unexpected LSDA encoding")
    typed = b[1] == 0x9b
    i = 2
    if typed:
        n, i = uleb(b, i)
        base = i+n
    require(b[i] == 1, "LSDA call-site encoding")
    size, i = uleb(b, i+1)
    stop = i+size
    if typed:
        require(stop+2 <= base and b[stop:stop+2] == b"\x7f\x00", "unexpected selector")
        end = (base+4) & ~3
        pad = stop+2
    else:
        end = (stop+3) & ~3
        pad = stop
    require(stop <= end <= len(b) and not any(b[pad:end]), "LSDA padding")
    rows = []
    last = 0
    while i < stop:
        a, i = uleb(b, i)
        n, i = uleb(b, i)
        landing, i = uleb(b, i)
        action, i = uleb(b, i)
        require(last <= a and action in (0, int(typed)), "call-site order or selector")
        last = a+n
        rows.append([a, n, landing, action])
    require(i == stop, "truncated call-site record")
    return end, rows


def outside(get, p):
    """Read just one preceding table. Never read across a prospective start."""
    h = get(p, 8)
    if h[:2] == b"\xff\xff":
        require(h[2] == 1, "untyped calls")
        size, i = uleb(h, 3)
        n = (i+size+3) & ~3
    else:
        require(h[:2] == b"\xff\x9b", "typed predecessor")
        size, i = uleb(h, 2)
        n = (i+size+4) & ~3
    body = get(p, n)
    require(table(body)[0] == n, "outside table length")
    return body


def extras(get, cursor, upper, model):
    # A single gap includes two unindexed tables also emitted by other
    # functions in this neighborhood. Those disjoint copies bound the gap.
    first, last = 0x29e8e80, 0x29e7d40
    copies = []
    starts = {i.address for i in decode(bytes.fromhex(model["body"]), 0)}
    for a, extent in ((first, 64), (last, 327)):
        _, q = neighbor(get, FDE[a])
        require(word(get(FDE[a]+12, 4), 0) == extent, "extra table owner extent")
        data = outside(get, q)
        sites = table(data)[1]
        require(all(x+y <= extent for x, y, _, _ in sites)
                and any(l and l not in starts for _, _, l, _ in sites), "incompatible landing pads")
        copies.append((a, q, data))
    head, tail = (entry[2] for entry in copies)
    require(upper-cursor == len(head)+len(tail)+len(model["lsda"])//2, "extra table sizes")
    require(get(cursor, len(head)) == head and get(upper-len(tail), len(tail)) == tail,
            "extra table witnesses")
    return cursor+len(head), [(a, q, len(b)) for a, q, b in copies]


def plans(inputs, get):
    results = {}
    for a, n in SUBJECTS.items():
        p = FDE[a]
        i = bisect_left(ORDER, p)
        lo, hi = ORDER[i-1], ORDER[i+1]
        cie, lower = neighbor(get, lo)
        next_cie, upper = neighbor(get, hi)
        obj = inputs[n]
        frame = bytearray.fromhex(obj["fde"])
        lsda = bytes.fromhex(obj["lsda"])
        require(cie == next_cie and lo+4+word(get(lo, 4), 0) == p
                and hi-p == len(frame) == word(frame, 0)+4, "FDE adjacency")
        require(frame[4:12] == bytes(8) and word(frame, 12) == n
                and frame[16:21] == b"\x04"+bytes(4), "FDE model")
        next_table = lower+len(outside(get, lower))
        copies = []
        if upper-next_table > len(lsda):
            addr, copies = extras(get, next_table, upper, obj)
        else:
            addr = upper-len(lsda)
            require(next_table == addr, "adjacent LSDA")
        require(lower < addr < upper and not addr % 4, "LSDA bounds")
        size, calls = table(lsda)
        require(size == len(lsda) and any(r[2] for r in calls), "LSDA extent or actions")
        struct.pack_into("<ii", frame, 4, p+4-cie, a-p-8)
        struct.pack_into("<i", frame, 17, addr-p-17)
        results[a] = dict(fde=(p, bytes(frame)), lsda=(addr, lsda), cie=cie,
                          neighbors=[lo, hi, lower, upper], outside_copies=copies, calls=calls)
    return results
