#!/usr/bin/env python3
"""Owner hints for node 115 functions that carry only standard-library panic Locations. Static reading only.

Population: every .eh_frame .text range of at least --min bytes whose RIP-relative leas reach panic Locations, all in
library/alloc, library/core, library/std or the std /rust/deps crates (classes from the alloc evidence inventory).

Each range gets a callee profile from direct calls (e8 rel32) to other range starts, with the owner of each callee
taken from registered windows of exactly that extent (dependency tag, else first-party component):
  library-shaped   at most 2 callees, none of them first-party or vendored-crate code
  calls-non-library  at least one callee is a registered first-party or vendored-crate window; hint = the most
                   frequent such owner
  unresolved       anything else (callees open or library only, 3 or more of them)
Registered ranges of the same population measure each class: how many are owned by which dependency or component.
"""
import argparse, collections, csv, hashlib, json, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "research/work-items/RE-002-node115-alloc-evidence-inventory"))
import inventory as I  # noqa: E402
import numpy as np  # noqa: E402
import bisect  # noqa: E402

LIBDEP = frozenset(["rust-alloc", "rust-core", "rust-std"])


def owner_of(w):
    return w.get("dependency") or ("first-party:" + w.get("component", "?"))


def classify(callee_owners):
    known = [o for o in callee_owners if o is not None]
    nonlib = collections.Counter(o for o in known if o not in LIBDEP)
    if nonlib:
        return "calls-non-library", nonlib.most_common(1)[0][0]
    if len(callee_owners) <= 2:
        return "library-shaped", ""
    return "unresolved", ""


def group(o):
    if o in LIBDEP:
        return o
    return "first-party" if o.startswith("first-party:") else "other-dependency"


def run(minimum):
    data = I.TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != I.SHA:
        raise SystemExit("target digest")
    sec = I.sections(data)
    tva, toff, tsize = sec[".text"]
    t = np.frombuffer(data, dtype=np.uint8, count=tsize, offset=toff)
    locs = I.locations(data, sec)
    ranges = sorted([r["start"], r["end"]] for r in I.fde_extents(data)[1] if r["section"] == ".text")
    starts = [s for s, _ in ranges]
    extent = dict(ranges)

    def holder(va):
        i = bisect.bisect_right(starts, va) - 1
        return starts[i] if i >= 0 and va < ranges[i][1] else None

    p = np.nonzero((t[:-6] == 0x48) | (t[:-6] == 0x4c))[0]
    p = p[(t[p + 1] == 0x8d) & (t[p + 2] & 0xc7 == 5)]
    dest = tva + p + 7 + I.rel32(t, p + 3)
    hit = np.isin(dest, np.array(sorted(locs)))
    refs = collections.defaultdict(set)
    for at, to in zip(p[hit].tolist(), dest[hit].tolist()):
        f = holder(tva + at)
        if f is not None:
            refs[f].add(locs[to][0])
    q = np.nonzero(t[:-4] == 0xe8)[0]
    callee = tva + q + 5 + I.rel32(t, q + 1)
    ok = np.isin(callee, np.array(starts))
    callers = collections.defaultdict(set)
    callees = collections.defaultdict(set)
    for at, to in zip(q[ok].tolist(), callee[ok].tolist()):
        f = holder(tva + at)
        if f is not None and f != to:
            callers[to].add(f)
            callees[f].add(to)
    windows = [w for w in I.load_registry(ROOT)["windows"] if w["target"] == "node115"]
    owner = {}
    for w in windows:
        if extent.get(w["start"]) == w["end"]:
            owner[w["start"]] = owner_of(w)
    covered = sorted([w["start"], w["end"]] for w in windows)
    opens = [s for s, _ in covered]
    reach = list(np.maximum.accumulate([e for _, e in covered]))

    def touched(s, e):
        i = bisect.bisect_left(opens, e)
        return i > 0 and reach[i - 1] > s

    rows, calib = [], collections.defaultdict(collections.Counter)
    for s, e in ranges:
        r = refs.get(s)
        if e - s < minimum or not r or not r <= I.LIB:
            continue
        cos = [owner.get(c) for c in sorted(callees.get(s, []))]
        klass, hint = classify(cos)
        if s in owner:
            calib[klass][group(owner[s])] += 1
            continue
        if touched(s, e):
            continue
        prof = collections.Counter(o or "open" for o in cos)
        rows.append({"start": hex(s), "end": hex(e), "bytes": e - s, "class": klass, "owner_hint": hint,
                     "location_classes": ",".join(sorted(r)), "direct_callers": len(callers.get(s, [])),
                     "callees": len(cos),
                     "callee_owners": ";".join("%s=%d" % kv for kv in sorted(prof.items(), key=lambda kv: (-kv[1], kv[0])))})
    rows.sort(key=lambda x: (-x["bytes"], x["start"]))
    summary = {"target_sha256": I.SHA, "min_bytes": minimum,
               "open": {k: {"functions": sum(1 for x in rows if x["class"] == k),
                            "bytes": sum(x["bytes"] for x in rows if x["class"] == k)}
                        for k in ["library-shaped", "calls-non-library", "unresolved"]},
               "open_hints": dict(sorted(collections.Counter(x["owner_hint"] for x in rows if x["owner_hint"]).items())),
               "registered_calibration": {k: dict(sorted(v.items())) for k, v in sorted(calib.items())}}
    return summary, rows


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--min", type=int, default=4096)
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args(argv)
    summary, rows = run(a.min)
    print(json.dumps(summary, indent=1, sort_keys=True))
    if a.write:
        (PACKET / "summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n")
        with (PACKET / "hints.tsv").open("w", newline="") as h:
            w = csv.DictWriter(h, fieldnames=list(rows[0]), delimiter="\t", lineterminator="\n")
            w.writeheader()
            w.writerows(rows)
        return 0
    old = json.loads((PACKET / "summary.json").read_text())
    if old != summary:
        print("summary.json differs from this run")
        return 1
    with (PACKET / "hints.tsv").open() as h:
        got = list(csv.DictReader(h, delimiter="\t"))
    if [{k: str(v) for k, v in r.items()} for r in rows] != got:
        print("hints.tsv differs from this run")
        return 1
    print("summary.json and hints.tsv reproduce")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
