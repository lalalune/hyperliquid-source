#!/usr/bin/env python3
"""Duplicate panic-Location census of node #115 (RE-002 / #11391, codegen-units).

    python3 census.py [BINARY] [--write]

Reads only the pinned ELF. A Rust panic `Location` is a 24-byte record in
.data.rel.ro: a pointer (R_X86_64_RELATIVE into .rodata) to the file name, its
length, then line and column (u32). The census lists every such record, groups
records by content (file, line, column) and, inside three windows bounded by
dependency crates, derives a lower bound on the number of distinct objects
(codegen units) that hold the window's records: two records with equal content
cannot come from one object (harness-control.json), and each object's records
are contiguous and in object order.
"""
import collections
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# (window name, first-party source directory, dependency crate whose longest run
#  precedes the window, dependency crate whose longest run follows it). node-bin is the
#  second window with node/ sources, between h2 and httparse: the crate that sorts there
#  (probably the binary crate) and holds node/ code.
WINDOWS = [("l1", "l1", "k256", "log4rs"),
           ("base", "base", "aurora-engine-modexp", "base64"),
           ("node", "node", "sys:miniz_oxide", "parking_lot_core"),
           ("node-bin", "node", "h2", "httparse")]


def sections(b):
    shoff, = struct.unpack_from("<Q", b, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", b, 0x3A)
    raw = [struct.unpack_from("<IIQQQQ", b, shoff + i * shentsize) for i in range(shnum)]
    stro = raw[shstrndx][4]
    out = {}
    for name, typ, flags, addr, off, size in raw:
        n = b[stro + name:b.index(b"\0", stro + name)].decode()
        out[n] = (typ, addr, off, size)
    return out


def locations(b, pointers=False):
    s = sections(b)

    def a2o(a):
        for typ, addr, off, size in s.values():
            if typ != 8 and addr and addr <= a < addr + size:
                return off + a - addr
        raise ValueError(hex(a))
    rel = {}
    _, _, ro, rs = s[".rela.dyn"]
    for i in range(0, rs, 24):
        off, info, add = struct.unpack_from("<QQq", b, ro + i)
        if info & 0xFFFFFFFF == 8:
            rel[off] = add
    _, da, _, dsz = s[".data.rel.ro"]
    _, ra, _, rsz = s[".rodata"]
    out = []
    for a in range(da, da + dsz - 23, 8):
        p = rel.get(a)
        if p is None or not ra <= p < ra + rsz:
            continue
        ln, line, col = struct.unpack_from("<QII", b, a2o(a + 8))
        if not (4 <= ln < 400 and 0 < line < 200000 and 0 < col < 1000):
            continue
        name = b[a2o(p):a2o(p) + ln].rstrip(b"\0")
        if name.endswith(b".rs"):
            out.append((a, name.decode("utf8", "replace"), line, col) + ((p,) if pointers else ()))
    return out


def crate(f):
    m = re.search(r"z_vendor/([^/]+)/", f) or re.search(r"z_forks/([^/]+)/", f)
    if m:
        return re.sub(r"-\d+\.\d+\.\d+.*$", "", m.group(1))
    m = re.search(r"/library/([^/]+)/", f) or re.search(r"/rust/deps/([^/]+)/", f)
    if m:
        return "sys:" + re.sub(r"-\d+\.\d+\.\d+.*$", "", m.group(1))
    return "FP:" + f.split("/src/")[0]


def min_objects(contents):
    """Fewest contiguous blocks such that no block holds one content twice."""
    last, iv = {}, []
    for i, v in enumerate(contents):
        if v in last:
            iv.append((last[v], i))
        last[v] = i
    iv.sort(key=lambda x: x[1])
    cuts, cur = [], -1
    for a, b in iv:
        if cur > a:
            continue
        cur = b
        cuts.append(b)
    return len(cuts) + 1


def census(locs, file_pointers=None):
    runs = []
    for a, f, l, c in locs:
        k = crate(f)
        if runs and runs[-1][0] == k:
            runs[-1][2] = a
            runs[-1][3] += 1
        else:
            runs.append([k, a, a, 1])

    def longest(k):
        return max((r for r in runs if r[0] == k), key=lambda r: (r[3], -r[1]))
    content = collections.Counter((f, l, c) for _, f, l, c in locs)
    doc = {"target_sha256": SHA, "records": len(locs), "distinct_contents": len(content),
           "multiplicity_histogram": {str(k): v for k, v in sorted(collections.Counter(content.values()).items())},
           "global_max": [{"file": f, "line": l, "col": c, "copies": n}
                          for (f, l, c), n in sorted(content.items(), key=lambda x: (-x[1], x[0]))[:3]],
           "windows": []}
    if file_pointers is not None:
        # One name string per file in the whole image: the linker merged the per-object
        # copies, so file-name pointers carry no object identity.
        doc["file_names"] = len({f for _, f, _, _ in locs})
        doc["file_name_pointers"] = len(file_pointers)
    for name, fp, lo_k, hi_k in WINDOWS:
        lo, hi = longest(lo_k), longest(hi_k)
        own = [a for a, f, _, _ in locs if lo[2] < a < hi[1] and crate(f) == "FP:" + fp]
        inside = [(a, (f, l, c)) for a, f, l, c in locs if own[0] <= a <= own[-1]]
        cnt = collections.Counter(v for _, v in inside)
        top = max(cnt.values())
        key = min(k for k, n in cnt.items() if n == top)
        doc["windows"].append({
            "window": name, "source_dir": fp,
            "lower_anchor": {"crate": lo_k, "run": [hex(lo[1]), hex(lo[2])], "records": lo[3]},
            "upper_anchor": {"crate": hi_k, "run": [hex(hi[1]), hex(hi[2])], "records": hi[3]},
            "core": [hex(own[0]), hex(own[-1])], "own_records": len(own),
            "records": len(inside), "distinct_contents": len(cnt),
            "max_copies": top, "max_content": {"file": key[0], "line": key[1], "col": key[2]},
            "max_content_records": [hex(a) for a, v in inside if v == key],
            "min_objects": min_objects([v for _, v in inside]),
            "multiplicity_histogram": {str(k): v for k, v in sorted(collections.Counter(cnt.values()).items())}})
    return doc


def load(path=None):
    p = Path(path) if path else ROOT / "artifacts/node/115/hl-node"
    b = p.read_bytes()
    if hashlib.sha256(b).hexdigest() != SHA:
        raise SystemExit("FAILED: not the #115 binary: " + str(p))
    return b


def main(argv):
    args = [a for a in argv if not a.startswith("--")]
    b = load(args[0] if args else None)
    doc = census(locations(b), {p for *_, p in locations(b, True)})
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    if "--write" in argv:
        (HERE / "census.json").write_text(text, encoding="utf-8")
    for w in doc["windows"]:
        print(f"{w['window']:8s} core {w['core'][0]}..{w['core'][1]} records {w['records']} "
              f"max copies {w['max_copies']} ({w['max_content']['file'].split('/')[-1]}:"
              f"{w['max_content']['line']}:{w['max_content']['col']}) min objects {w['min_objects']}")
    print(f"records {doc['records']} distinct {doc['distinct_contents']}; file names {doc['file_names']}, "
          f"name pointers {doc['file_name_pointers']}")
    return doc


if __name__ == "__main__":
    main(sys.argv[1:])
