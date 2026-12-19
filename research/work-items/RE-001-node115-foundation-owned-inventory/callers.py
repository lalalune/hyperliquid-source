"""Direct callers of every function in the foundation inventory universe (node #115, read as data).

    callers.py --write   decode the image and write callers.tsv
    callers.py --check   decode again and compare with callers.tsv (needs artifacts/node/115/hl-node)

A caller is a function whose call or jump lands inside the listed function (self edges dropped). Edges come from the
decoder of RE-001-node115-fde-component-ownership (ownership.graph). inventory.py reads callers.tsv; it never reads the image.
"""
import bisect, collections, csv, io, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-fde-component-ownership"))
sys.path.insert(0, str(HERE))


def build():
    import ownership as o
    import inventory as inv
    image, fdes, rows = o.graph(6)
    starts = [s for s, _ in fdes]

    def containing(va):
        i = bisect.bisect_right(starts, va) - 1
        return starts[i] if i >= 0 and va < fdes[i][1] else None

    up = collections.defaultdict(set)
    for start, branches, _, _, _ in rows:
        for c in {containing(t) for t in branches} - {None, start}:
            up[c].add(start)
    owners = {int(r["start_va"], 16): r for r in inv.read_tsv(inv.OWNERS)}
    sources, _ = inv.universe(owners)
    buf = io.StringIO()
    buf.write("start_va\tcallers\n")
    for s in sorted(sources):
        buf.write("0x%x\t%s\n" % (s, " ".join("0x%x" % c for c in sorted(up.get(s, ())))))
    return buf.getvalue()


def main(argv):
    mode = argv[1] if len(argv) > 1 else "--check"
    text = build()
    if mode == "--write":
        (HERE / "callers.tsv").write_text(text, encoding="utf-8")
    elif mode == "--check":
        if (HERE / "callers.tsv").read_text(encoding="utf-8") != text:
            raise SystemExit("callers.tsv mismatch")
    else:
        raise SystemExit(__doc__)
    n = text.count("\n") - 1
    print("callers %s: %d functions, %d with callers" % (mode[2:], n, sum(1 for l in text.splitlines()[1:] if l.split("\t")[1])))


if __name__ == "__main__":
    main(sys.argv)
