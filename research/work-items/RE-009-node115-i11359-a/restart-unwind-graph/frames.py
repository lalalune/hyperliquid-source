# SPDX-License-Identifier: MIT
"""Cross-check the restart call graph against .eh_frame and .gcc_except_table."""
import contextlib
import io
import sys
from collections import Counter
from pathlib import Path

prior = Path(__file__).resolve().parents[1] / "restart-drop-locations"
sys.path[:0] = ["tools", str(prior)]
import unwind_compare_115 as u

with contextlib.redirect_stdout(io.StringIO()) as capture:
    import locations as loc
log = capture.getvalue().encode()
assert log == (prior / "offline.log").read_bytes()
p = loc.p
print("target", p.hashlib.sha256(p.data).hexdigest(), "graph", p.hashlib.sha256(log).hexdigest())
image = u.Image(p.data)
root = loc.root
reader = (0x1b44f30, 0x4bacee0)


def same(l, r):
    return all(l[k] == r[k] for k in (*u.FIELDS, "sites", "filters"))


def frame(a):
    f = image.frame(a)
    assert f["range"] == len(p.raw(a))
    return f


def show(f):
    print("VA FDE CIE LSDA", *(hex(f[k] or 0) for k in ("start", "fde", "cie_va", "lsda_va")),
          f["range"], f["personality"], *(v.hex() if v else "-" for v in
          (f["cie"], f["cfa"], f["lsda"])), f["types"])


def closed(pool):
    while True:
        keep = {pair for pair in pool if set(loc.results[pair][1]) <= pool}
        if keep == pool:
            return keep
        pool = keep


if __name__ == "__main__":
    equal = set()
    counts = Counter()
    for pair in sorted(loc.results):
        l, r = map(frame, pair)
        reason = u.cause(l, r)
        counts[reason] += 1
        assert (reason == "equal") == same(l, r)
        if same(l, r):
            equal.add(pair)
        print("pair", loc.results[pair][0], reason, "prior", int(pair in loc.good))
        show(l)
        show(r)
    strict = closed(equal & loc.good)
    direct = set(loc.results[root][1])
    print("causes", sorted(counts.items()))
    print("strict local", len(equal & loc.good), "recursive", len(strict), "direct", len(strict & direct))
    print("lost direct", sorted((hex(x), hex(y)) for x, y in direct & (loc.good - strict)))
    for pair in (reader, root, (0x187a800, 0x484f530), (0x1880160, 0x4854c20)):
        l, r = map(frame, pair)
        print("focus", *map(hex, pair), u.cause(l, r))
        for f in (l, r):
            show(f)
            print("sites", f["sites"], f["filters"])
        for k in ("cfa", "cie", "lsda"):
            v = r[k]
            assert v and not same(r, dict(r, **{k:bytes([v[0] ^ 1]) + v[1:]}))
        assert not same(r, dict(r, personality=None))
        print("reject CFA CIE LSDA personality changes")
    assert counts == {"equal":366, "range":9}
    assert strict == loc.good and len(strict & direct) == 32
    assert all(same(frame(a),frame(b)) for a,b in
               (reader, root, (0x187a800,0x484f530), (0x1880160,0x4854c20)))
    losses = Counter()
    for pair in sorted(strict - direct):
        left, right = map(frame, pair)
        if not right["lsda"]:
            continue
        changed = bytearray(right["lsda"])
        changed[0] ^= 1
        assert not same(left, dict(right, lsda=bytes(changed)))
        losses[len(direct & (strict - closed(strict - {pair})))] += 1
    print("single nested LSDA mismatch: direct pairs lost -> trials", sorted(losses.items()))
    assert max(losses) > 0
