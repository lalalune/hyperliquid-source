"""Compare revm panic Locations in the node 115 ELF with source lines of three revm releases (read only)."""
import csv, hashlib, re, struct, sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VERSIONS = dict([
    ("revm-bytecode", ("11.0.1", "41.0.0", "43.0.0")), ("revm-context", ("18.0.3", "41.0.0", "43.0.3")),
    ("revm-context-interface", ("19.0.3", "41.0.0", "43.0.2")), ("revm-handler", ("20.0.3", "41.0.0", "43.0.3")),
    ("revm-interpreter", ("37.0.3", "41.0.0", "43.0.2")), ("revm-state", ("12.0.1", "41.0.0", "43.0.1")),
    ("revm-precompile", ("36.0.3", "41.0.0", "43.0.3")), ("alloy-eip7702", ("0.6.1", "0.6.3", "0.6.4")),
    ("alloy-primitives", ("1.4.1", "1.5.2", "1.5.7", "1.6.0", "1.6.1", "1.7.3", "1.8.1"))])
RELEASE = ("40.0.3", "41.0.0", "43.0.3")
MAY_PANIC = re.compile(r"unwrap|expect|panic|unreachable|assert|borrow|copy_from_slice|split_|saturating_div|slice|"
                       r"insert|remove|clone|[-+*/%]|\[|<<|>>|\bto\(\)")


def sections(b):
    off = struct.unpack_from("<Q", b, 40)[0]
    n, si = struct.unpack_from("<HH", b, 60)
    raw = [struct.unpack_from("<IIQQQQIIQQ", b, off + 64 * i) for i in range(n)]
    return dict((b[raw[si][4] + s[0]:b.index(b"\0", raw[si][4] + s[0])].decode(), (s[3], s[4], s[5])) for s in raw)


def target_locations(path=NODE):
    """Every distinct (tree, crate, file, line, column) whose path lies in a listed vendored or forked crate."""
    b = Path(path).read_bytes()
    if hashlib.sha256(b).hexdigest() != SHA:
        raise ValueError("not node 115")
    sec = sections(b)
    rva, roff, rsz = sec[".data.rel.ro"]
    sva, soff, ssz = sec[".rodata"]
    out = set()
    _, off, size = sec[".rela.dyn"]
    for i in range(off, off + size, 24):
        a, info, add = struct.unpack_from("<QQq", b, i)
        if info & 0xFFFFFFFF != 8 or not (rva <= a <= rva + rsz - 24 and sva <= add < sva + ssz):
            continue
        n, line, col = struct.unpack_from("<QII", b, a - rva + roff + 8)
        text = b[add - sva + soff:add - sva + soff + n] if 0 < n < 200 else b""
        m = re.fullmatch(rb"(?:.*/)?(z_vendor|z_forks)/([a-z0-9-]+)/(src/[a-z0-9_/]+\.rs)", text)
        if m and m[2].decode() in VERSIONS:
            out.add((m[1].decode(), m[2].decode(), m[3].decode(), line, col))
    return sorted(out)


def excerpts(path=PACKET / "excerpts.tsv"):
    with open(path, newline="") as f:
        return dict(((r["crate"], r["version"], r["file"], int(r["line"])), r["text"])
                    for r in csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


def fits(line, col):
    """The column starts a token of code, and the rest of the line holds an expression that can panic."""
    if not line or col > len(line) or line.lstrip().startswith("//"):
        return False
    at, before = line[col - 1], line[col - 2] if col > 1 else " "
    if not re.match(r"[A-Za-z0-9_(&*\[!\"<-]", at) or (re.match(r"\w", before) and re.match(r"\w", at)):
        return False
    return bool(MAY_PANIC.search(line[col - 1:]))


def score(locations, lines):
    out = defaultdict(list)
    for tree, crate, file, line, col in locations:
        for v in VERSIONS[crate]:
            out[tree, crate, v].append((fits(lines.get((crate, v, file, line), ""), col), file, line, col))
    return out


def totals(table):
    t = dict((r, [0, 0]) for r in RELEASE)
    for (tree, crate, v), rows in table.items():
        if tree == "z_vendor" and crate.startswith("revm"):
            r = RELEASE[VERSIONS[crate].index(v)]
            t[r][0] += sum(x[0] for x in rows)
            t[r][1] += len(rows)
    return t


def main():
    table = score(target_locations(), excerpts())
    for (tree, crate, v), rows in sorted(table.items()):
        miss = ["%s:%d:%d" % x[1:] for x in rows if not x[0]]
        print("%-8s %-23s %-7s %3d of %3d  %s" % (tree, crate, v, len(rows) - len(miss), len(rows), " ".join(miss[:3])))
    for r, (a, n) in totals(table).items():
        print("vendored crates of revm %s: %d of %d" % (r, a, n))


if __name__ == "__main__":
    sys.exit(main())
