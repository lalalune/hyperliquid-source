"""RE-005 #3912. Bound every action-wire copy in the 7f21f18d registry."""
import argparse
import bisect
import collections
import csv
import hashlib
import io
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
COPY = HERE.parent / "RE-001-node115-exact-copy-registration"
sys.path.insert(0, str(COPY))
from equiv import Compare, Image, SHA  # noqa: E402

PRIORITY = (0x2F10D70, 0x44B2AC0, 0x44B3E20, 0x44C4CB0, 0x46C9B70,
            0x50C7B10, 0x5382F60, 0x53AA8D0, 0x5A2FE40)


def require(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def scope():
    with (HERE / "scope.tsv").open() as f:
        return {int(r["start"], 16): r for r in csv.DictReader(f, delimiter="\t")}


def source_bytes(spec):
    data = (ROOT / spec["path"]).read_bytes()
    if spec["encoding"] == "hex":
        data = bytes.fromhex(data.decode())
    else:
        require(spec["encoding"] == "binary", "unknown source encoding")
    o = spec["offset"]
    body = data[o:o + spec["length"]]
    require(digest(body) == spec["body_sha256"], spec["path"])
    return body


def baseline(rows):
    """Read the unmodified comparison only on the base revision, before replacements."""
    wires = {}
    for suffix, group in (("", "strict"), ("-differing-callees", "differing")):
        shard = ROOT / f"research/byte-windows/exact-copies{suffix}.json"
        records = json.loads((COPY / f"{group}.json").read_bytes())["records"]
        for w in json.loads(shard.read_bytes())["windows"]:
            if w["component"] != "action-wire" or w.get("dependency"):
                continue
            s = w["start"]
            row = rows[s]
            old = records[w["relocations"]["pointer"][1]]
            require(s not in wires and w["id"] == row["id"] and old["start"] == s
                    and old["twin_start"] == int(row["twin"], 16)
                    and old["origin"] == row["origin"] and old["owner_rule"] == row["rule"]
                    and w["target_body_sha256"] == row["target_sha256"]
                    and w["source"]["body_sha256"] == row["prior_sha256"], hex(s))
            wires[s] = w
    require(wires.keys() == rows.keys(), "registry population differs")
    return wires


def callers(im, rows):
    """Byte hits prefilter only. Decode each candidate from its own FDE start."""
    fdes = sorted(im.frames)
    text = next(x for x in im.sec if x["name"] == ".text")
    code = im.read(text["address"], text["size"])
    pending = collections.defaultdict(dict)
    hits = collections.defaultdict(list)
    for pat, n in ((rb"(?=[\xe8\xe9](....))", 5),
                   (rb"(?=[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](....))", 7)):
        for m in re.finditer(pat, code, re.S):
            va = text["address"] + m.start()
            dst = va + n + struct.unpack("<i", m[1])[0]
            if dst in rows:
                idx = bisect.bisect_right(fdes, va) - 1
                if idx >= 0 and va + n <= im.frames[fdes[idx]]:
                    pending[fdes[idx]][va] = (dst, n)
    for parent, sites in sorted(pending.items()):
        for i in im.md.disasm_lite(im.read(parent, max(sites) - parent + 7), parent):
            va, size, name, _ = i
            if va in sites and size == sites[va][1] and name in ("call", "jmp", "lea"):
                hits[sites[va][0]].append(f"{parent:x}+{va-parent:x}/{im.read(va, size).hex()}")
    for at, dest in sorted(im.rel.items()):
        if dest in rows:
            hits[dest].append(f"slot@{at:x}")
    return hits


def field_kind(im, cmp, a, b, left, right):
    off, k, x, n = left
    _, _, y, _ = right
    if x == y:
        return "address", ""
    if a <= x < im.frames[a] and x - a == y - b:
        return "local", ""
    why = cmp.field(a, b, k, x, y, n)
    if not why:
        return ("copy-call" if k == "c" else "copy-data"), ""
    if k == "d":
        return ("pointer" if x in im.rel or y in im.rel else "data"), why
    if x not in im.frames or y not in im.frames:
        return "unbounded", why
    if im.frames[x] - x != im.frames[y] - y:
        return "extent", why
    if im.refs(x)[0] != im.refs(y)[0]:
        return "code", why
    return "nested", why


def classify(im, rows, hits, original):
    summary, failures = io.StringIO(), io.StringIO()
    stats = collections.Counter()
    classes = collections.Counter()
    negatives = 0
    cmp = Compare(im)
    print("start\tbytes\tprior_raw\tclass\trefs\tfirst_level_or_nested_inconsistencies\tcallers_hex", file=summary)
    print("start\toffset\tclass\ttwin_target\tcopy_target\ttwin_field\tcopy_field\treason", file=failures)
    for s, r in sorted(rows.items()):
        a, en = int(r["twin"], 16), int(r["end"], 16)
        n = en - s
        cur = im.read(s, n)
        require(im.frames[s] == en and im.frames[a] == a + n and digest(cur) == r["target_sha256"], hex(s))
        if original:
            old = source_bytes(original[s]["source"])
            require(len(old) == n and sum(i == j for i, j in zip(old, cur)) == int(r["prior_raw"]), r["id"])
        x, left, ca = im.refs(a)
        y, right, cb = im.refs(s)
        require(x == y and ca and cb and [i[:2] for i in left] == [i[:2] for i in right], r["id"])
        failures_here = collections.Counter()
        for f, g in zip(left, right):
            typ, why = field_kind(im, cmp, a, s, f, g)
            stats[typ] += 1
            if why:
                off = f[0]
                failures_here[typ] += 1
                print(hex(s), hex(off), typ, hex(f[2]), hex(g[2]), im.read(a + off, 4).hex(),
                      cur[off:off+4].hex(), why, file=failures, sep="\t")
        require(bool(failures_here) == r["id"].startswith("node115-dcopy-"), r["id"])
        if "data" in failures_here:
            result = "data"
        elif set(failures_here) & {"code", "extent", "unbounded", "pointer"}:
            result = "direct"
        elif failures_here:
            result = "nested"
        else:
            result = "strict"
        classes[result] += 1
        desc = ",".join(f"{k}={v}" for k, v in sorted(failures_here.items()))
        print(hex(s), n, r["prior_raw"], result, len(left), desc, ",".join(hits[s]),
              file=summary, sep="\t")
        # Each registration must reject a non-relocation bit flip and a shortened FDE.
        mask = {i for o, *_ in right for i in range(o, o+4)}
        j = next(i for i in range(n) if i not in mask)
        bad = bytearray(y)
        bad[j] ^= 1
        require(bytes(bad) != x and n - 1 != im.frames[s] - s, r["id"])
        negatives += 2
    print("FDE groups", dict(sorted(classes.items())), "field classes", dict(sorted(stats.items())))
    print("xrefs", sum(map(len, hits.values())), "FDEs with an xref", len([s for s in rows if hits[s]]),
          "fixed-byte and size controls", negatives)
    return {"ledger.tsv": summary.getvalue(), "conflicts.tsv": failures.getvalue()}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--write", action="store_true")
    p.add_argument("--baseline", action="store_true")
    args = p.parse_args()
    rows = scope()
    im = Image()
    require(digest(im.raw) == SHA and len(rows) == 272, "scope or SHA")
    original = baseline(rows) if args.baseline else None
    print("node115", SHA, "scope", len(rows), "bytes", sum(im.frames[s]-s for s in rows),
          "prior raw", sum(int(r["prior_raw"]) for r in rows.values()))
    hits = callers(im, rows)
    result = classify(im, rows, hits, original)
    for name, text in result.items():
        dst = HERE / name
        if args.write:
            dst.write_text(text)
        require(dst.read_text() == text, "stale " + name)
        print(digest(text.encode()), name)


if __name__ == "__main__":
    main()
