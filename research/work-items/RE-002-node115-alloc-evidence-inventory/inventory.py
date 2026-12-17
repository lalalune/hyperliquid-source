"""Which node 115 functions do panic Locations and direct callers tie to Rust alloc? Static reading only; the target is never run.

1. Every 24-byte panic Location in .data.rel.ro (file pointer from an R_X86_64_RELATIVE addend into .rodata, length,
   line, column) is classed by its file path: library/alloc, library/core, library/std, the /rust/deps crates of std,
   vendored crate (z_vendor or a cargo path) or first-party.
2. Every RIP-relative lea in .text that points at a Location ties that Location to the unwind range holding it.
3. Every direct call (e8 rel32) to the start of an unwind range gives a caller edge.
4. Open ranges (no registered window with that exact extent) are put in tiers; registered ranges give the precision
   of each tier: the share of registered bodies in the tier whose window says dependency rust-alloc.
"""
import argparse, bisect, collections, csv, hashlib, json, struct, sys
from pathlib import Path

import numpy as np

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LIB = frozenset(["alloc", "core", "std", "std-deps"])
TIERS = [["T1", "Location files only in library/alloc"],
         ["T1b", "Location files in library/alloc and other standard library files only"],
         ["T2", "no Location; every direct caller is a registered rust-alloc window"],
         ["X", "library/alloc Location next to a vendored-crate or first-party Location"]]


def sections(data):
    shoff, = struct.unpack_from("<Q", data, 40)
    size, count, names = struct.unpack_from("<HHH", data, 58)
    heads = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * size) for i in range(count)]
    strtab = heads[names][4]
    out = {}
    for h in heads:
        name = data[strtab + h[0]:data.index(b"\0", strtab + h[0])].decode()
        out[name] = [h[3], h[4], h[5]]
    return out


def kind(path):
    if "library/alloc/" in path:
        return "alloc"
    if "library/core/" in path:
        return "core"
    if "library/std/" in path:
        return "std"
    if "/rust/deps/" in path:
        return "std-deps"
    if "/z_vendor/" in path or "/.cargo/" in path or "registry/src" in path:
        return "crate"
    return "first-party"


def locations(data, sec):
    ro, drr, rela = sec[".rodata"], sec[".data.rel.ro"], sec[".rela.dyn"]
    relative = {}
    for i in range(0, rela[2], 24):
        where, info, addend = struct.unpack_from("<QQq", data, rela[1] + i)
        if info & 0xffffffff == 8:
            relative[where] = addend
    found = {}
    for p in range(0, drr[2] - 24, 8):
        ptr = relative.get(drr[0] + p)
        if ptr is None or not ro[0] <= ptr < ro[0] + ro[2]:
            continue
        length, line, col = struct.unpack_from("<QII", data, drr[1] + p + 8)
        if not 1 <= length < 400 or not 0 < line < 200000 or not 0 < col < 500:
            continue
        raw = data[ptr - ro[0] + ro[1]:ptr - ro[0] + ro[1] + length]
        try:
            path = raw.decode()
        except UnicodeDecodeError:
            continue
        if path.endswith(".rs"):
            found[drr[0] + p] = [kind(path), path]
    return found


def rel32(t, at):
    v = t[at].astype(np.int64) | t[at + 1].astype(np.int64) << 8 | t[at + 2].astype(np.int64) << 16 | t[at + 3].astype(np.int64) << 24
    return np.where(v >= 2 ** 31, v - 2 ** 32, v)


def short(path):
    parts = path.split("/")
    return "/".join(parts[parts.index("src") + 1:]) if "src" in parts else parts[-1]


def group(o):
    return o if o in ["rust-alloc", "rust-core", "rust-std", "first-party"] else "other-dependency"


def run():
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise SystemExit("target digest")
    sec = sections(data)
    tva, toff, tsize = sec[".text"]
    t = np.frombuffer(data, dtype=np.uint8, count=tsize, offset=toff)
    locs = locations(data, sec)
    ranges = sorted([r["start"], r["end"]] for r in fde_extents(data)[1] if r["section"] == ".text")
    starts = [s for s, _ in ranges]
    extent = dict(ranges)

    def holder(va):
        i = bisect.bisect_right(starts, va) - 1
        return starts[i] if i >= 0 and va < ranges[i][1] else None

    p = np.nonzero((t[:-6] == 0x48) | (t[:-6] == 0x4c))[0]
    p = p[(t[p + 1] == 0x8d) & (t[p + 2] & 0xc7 == 5)]
    dest = tva + p + 7 + rel32(t, p + 3)
    hit = np.isin(dest, np.array(sorted(locs)))
    refs = collections.defaultdict(set)
    files = collections.defaultdict(collections.Counter)
    for at, to in zip(p[hit].tolist(), dest[hit].tolist()):
        f = holder(tva + at)
        if f is not None:
            refs[f].add(locs[to][0])
            if locs[to][0] == "alloc":
                files[f][short(locs[to][1])] += 1
    q = np.nonzero(t[:-4] == 0xe8)[0]
    callee = tva + q + 5 + rel32(t, q + 1)
    ok = np.isin(callee, np.array(starts))
    callers = collections.defaultdict(set)
    for at, to in zip(q[ok].tolist(), callee[ok].tolist()):
        f = holder(tva + at)
        if f is not None and f != to:
            callers[to].add(f)
    windows = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"]
    owner = {}
    for w in windows:
        if extent.get(w["start"]) == w["end"]:
            owner[w["start"]] = w.get("dependency") or "first-party"
    covered = sorted([w["start"], w["end"]] for w in windows)
    opens = [s for s, _ in covered]
    reach = list(np.maximum.accumulate([e for _, e in covered]))

    def touched(s, e):
        i = bisect.bisect_left(opens, e)
        return i > 0 and reach[i - 1] > s

    def tier(a):
        r = refs.get(a)
        if r:
            if "alloc" not in r:
                return None
            if r == set(["alloc"]):
                return "T1"
            return "T1b" if r <= LIB else "X"
        cs = callers.get(a)
        if cs and all(owner.get(x) == "rust-alloc" for x in cs):
            return "T2"
        return None

    listed = set()
    lst = ROOT / "research/work-items/RE-002-node115-alloc-similarity-inventory/allocated.tsv"
    with lst.open() as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            listed.add(int(row["start"], 16))
    out_tiers = {}
    rows = []
    for s, e in ranges:
        if s in owner or touched(s, e):
            continue
        k = tier(s)
        if k is None:
            continue
        rows.append({"start": hex(s), "end": hex(e), "bytes": e - s, "tier": k,
                     "alloc_location_files": ",".join(f for f, _ in files[s].most_common()),
                     "location_classes": ",".join(sorted(refs.get(s, []))),
                     "direct_callers": len(callers.get(s, [])),
                     "on_alloc_work_list": "yes" if s in listed else "no"})
    for name, rule in TIERS:
        c, b = collections.Counter(), collections.Counter()
        for a, o in owner.items():
            if tier(a) == name:
                c[group(o)] += 1
                b[group(o)] += extent[a] - a
        bands = []
        for lo, hi in [[0, 1024], [1024, 4096], [4096, 1 << 40]]:
            sel = [o for a, o in owner.items() if tier(a) == name and lo <= extent[a] - a < hi]
            here = [r for r in rows if r["tier"] == name and lo <= r["bytes"] < hi]
            bands.append({"from": lo, "below": hi, "registered": len(sel), "registered_rust_alloc": sel.count("rust-alloc"), "open": len(here)})
        here = [r for r in rows if r["tier"] == name]
        out_tiers[name] = {"rule": rule, "registered": sum(c.values()), "registered_bytes": sum(b.values()),
                           "registered_by_owner": dict(sorted(c.items())), "registered_bytes_by_owner": dict(sorted(b.items())),
                           "open": len(here), "open_bytes": sum(r["bytes"] for r in here),
                           "open_on_work_list": sum(r["on_alloc_work_list"] == "yes" for r in here), "by_size": bands}
    by_file = collections.Counter()
    by_file_bytes = collections.Counter()
    for r in rows:
        if r["tier"] in ["T1", "T1b"] and r["alloc_location_files"]:
            top = r["alloc_location_files"].split(",")[0]
            by_file[top] += 1
            by_file_bytes[top] += r["bytes"]
    reg_alloc = [a for a, o in owner.items() if o == "rust-alloc"]
    snapshot = {
        "target_sha256": SHA,
        "unwind_ranges": len(ranges),
        "locations": dict(sorted(collections.Counter(k for k, _ in locs.values()).items())),
        "location_leas": int(hit.sum()),
        "ranges_with_location": len(refs),
        "registered_exact_ranges": len(owner),
        "registered_rust_alloc": {"ranges": len(reg_alloc), "bytes": sum(extent[a] - a for a in reg_alloc)},
        "tiers": out_tiers,
        "t1_t1b_open_by_first_alloc_file": [[f, n, by_file_bytes[f]] for f, n in by_file.most_common()],
    }
    return snapshot, rows


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args(argv)
    snapshot, rows = run()
    text = json.dumps(snapshot, indent=1, sort_keys=True) + "\n"
    print(text, end="")
    if args.write:
        snap = PACKET / "snapshot.json"
        snap.write_text(text)
        tsv = PACKET / "open.tsv"
        with tsv.open("w", newline="") as handle:
            w = csv.DictWriter(handle, fieldnames=list(rows[0]), delimiter="\t", lineterminator="\n")
            w.writeheader()
            w.writerows(rows)


if __name__ == "__main__":
    main(sys.argv[1:])
