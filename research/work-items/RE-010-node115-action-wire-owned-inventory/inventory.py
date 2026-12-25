"""Classify the functions that could belong to action-wire in node #115. See README.md.

The class of a row depends on the image and on frontier.tsv and registered.tsv, the
registry state at --write time. Later registrations are reported, not treated as errors.
"""
import argparse
import csv
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "tools"))
from graph import Graph  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OWN = ("l1/src/action/", "l1/src/action_delayer.rs")
SHARED = ("base/src/", "net_utils/src/", "global_constants/src/", "bincode_fork/src/", "db/src/")
FIRST = re.compile(r"(?:^|/)((?:l1|node|base|net_utils|info_server|evm_rpc|db|bincode_fork|global_constants)/src/.+\.rs)$")
BACKED = ("registered", "source-path", "type-strings")  # inventory.tsv; tools/catalogue.py counts it as module scope
UNDECIDED = ("caller-only", "lead", "library-instance", "lead-library")
COVER = 0.9  # share of an action-wire type's variant names, or of its field names, a function must reference
COLUMNS = ["start", "end", "size", "class", "sources", "action_wire_callers", "other_callers"]


def paths(g, start, cache={}):
    """First-party and library source files named by panic Locations of one function."""
    if start not in cache:
        first, library = set(), False
        for t in g.refs(start)[1]:
            blob = g.read(t, 24) if t in g.rel and t + 8 not in g.rel else b""
            n = int.from_bytes(blob[8:16], "little")
            text = g.read(g.rel[t], n).decode("latin1") if len(blob) == 24 and 4 < n < 200 else ""
            if not text.endswith(".rs"):
                continue
            m = FIRST.search(text)
            if m and "z_vendor" not in text and "z_forks" not in text:
                first.add(m.group(1))
            else:
                library = True
        cache[start] = (frozenset(first), library)
    return cache[start]


def type_names():
    with (HERE / "types.tsv").open() as handle:
        rows = list(csv.DictReader(handle, delimiter="\t"))
    names = {r["type"]: r["names"].split(",") for r in rows}
    fields = {r["type"] + " fields": r["fields"].split(",") for r in rows if r["fields"]}
    return {**names, **fields}


def coverage(g, types):
    """(function, type) -> how many of the type's variant (or field) names its .rodata operands start with.

    Names shorter than 3 characters never count: a .rodata operand starts with "a" too often to tie code to a type.
    """
    ro, off, size = g.sec[".rodata"]
    hits = {}
    for s, targets in g.ro_users.items():
        text = [g.raw[off + t - ro:off + t - ro + 48] for t in targets]
        for name, names in types.items():
            hit = sum(len(n) >= 3 and any(x.startswith(n.encode()) for x in text) for n in names)
            if hit:
                hits[s, name] = hit
    return hits


def name_table(g, start, cache={}):
    """Strings of a &[&str] slice in .data.rel.ro at start (serde's VARIANTS / FIELDS).

    The slice ends at the first entry that is not a (relocated pointer, length) pair or at
    the next address some function loads, which starts another object.
    """
    if start not in cache:
        names, slot = [], start
        while slot in g.rel and slot + 8 not in g.rel and (slot == start or slot not in g.data_users):
            n = int.from_bytes(g.read(slot + 8, 8), "little")
            if not 0 < n < 200:
                break
            names.append(g.read(g.rel[slot], n).decode("latin1"))
            slot += 16
        cache[start] = names
    return cache[start]


def table_users(g, types):
    """Functions that load a name slice that matches one type: COVER of the type's names are in the slice and COVER
    of the slice's names are the type's. A larger type that holds all of a smaller type's names is not that type."""
    out = {}
    for t, users in g.data_users.items():
        if t not in g.rel:
            continue
        table = set(name_table(g, t))
        if len(table) < 4:
            continue
        best = max(types, key=lambda name: len(table & set(types[name])) / len(table | set(types[name])))
        both = len(table & set(types[best]))
        if both >= COVER * len(set(types[best])) and both >= COVER * len(table):
            for s in users:
                out[s] = best
    return out


def type_users(g, types):
    """Functions whose .rodata operands, or a name slice they load, hold at least COVER of one type's names."""
    out = table_users(g, types)
    out.update({s: name for (s, name), hit in coverage(g, types).items() if hit >= COVER * len(types[name])})
    return out


def classify(g, registered, frontier, leads, types=None):
    """registered: action-wire windows. frontier: other registered starts. leads: extra rows to place."""
    users = sorted({s for t in g.data_users if t in g.rel for s in g.data_users[t]})
    source = {s for s in users if any(p.startswith(OWN) for p in paths(g, s)[0])}
    rows = {s: "registered" for s in registered}
    for s in source - set(rows) - frontier:
        own_only = all(p.startswith(OWN + SHARED) for p in paths(g, s)[0])
        rows[s] = "source-path" if own_only else "mixed-source"
    grown = set(rows)
    while True:
        new = {}
        reach = {c for s in grown for c in g.calls.get(s, ())} | leads
        for s in reach - grown - frontier:
            callers = g.callers_of.get(s, set())
            first, library = paths(g, s)
            if callers and callers.issubset(grown) and all(p.startswith(OWN + ("base/src/",)) for p in first):
                new[s] = "library-instance" if library else "base-instance" if first else "caller-only"
        if not new:
            break
        rows.update(new)
        grown |= set(new)
    for s in leads - set(rows) - frontier:
        first, library = paths(g, s)
        other = [p for p in first if not p.startswith(OWN + SHARED)]
        rows[s] = "other-source" if other else "lead-library" if library else "lead"
    for s in set(type_users(g, types or type_names())) - frontier:
        first, library = paths(g, s)
        if rows.get(s, "caller-only") in UNDECIDED and all(p.startswith(OWN + SHARED) for p in first):
            rows[s] = "type-library" if library else "type-strings"
    return rows


def table(g, rows):
    grown = {s for s, c in rows.items() if not c.startswith(("lead", "other"))}
    out = []
    for s in sorted(rows):
        callers = g.callers_of.get(s, set())
        out.append({"start": hex(s), "end": hex(g.fde[s]), "size": g.fde[s] - s, "class": rows[s],
                    "sources": ",".join(sorted(p for p in paths(g, s)[0])),
                    "action_wire_callers": len(callers & grown), "other_callers": len(callers - grown)})
    return out


def summary(out):
    n, b = Counter(), Counter()
    for r in out:
        n[r["class"]] += 1
        b[r["class"]] += int(r["size"])
    return {c: {"functions": n[c], "bytes": b[c]} for c in sorted(n)}


def controls(g, registered, frontier, leads, rows):
    """Each edit of the inputs must change the classification."""
    from copy import copy
    probe = next(s for s in sorted(rows) if rows[s] in ("source-path", "type-strings"))
    inner = next(s for s in sorted(rows) if rows[s] == "caller-only")
    outside = next(s for s in g.starts if s not in rows and s not in frontier)
    yield "dropped window", classify(g, registered - {min(registered)}, frontier, leads) != rows
    yield "window registered elsewhere", classify(g, registered, frontier | {probe}, leads) != rows
    other = copy(g)
    other.callers_of = {**g.callers_of, inner: g.callers_of[inner] | {outside}}
    yield "caller outside action-wire", classify(other, registered, frontier, leads).get(inner) != rows[inner]
    yield "variant names withheld", classify(g, registered, frontier, leads, {"none": ["\0"]}) != rows


def column(name):
    with (HERE / name).open() as handle:
        return {int(r["start"], 16) for r in csv.DictReader(handle, delimiter="\t")}


def live():
    import byte_progress
    own, other = set(), set()
    for w in byte_progress.load_registry(ROOT, "research/byte-windows.json")["windows"]:
        if w["target"] == "node115":
            (own if w["component"] == "action-wire" and not w.get("dependency") else other).add(w["start"])
    return own, other


def put(name, columns, rows):
    with (HERE / name).open("w", newline="") as handle:
        w = csv.DictWriter(handle, columns, delimiter="\t", lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(raw).hexdigest() != SHA:
        sys.exit("wrong target digest")
    g = Graph(raw)
    leads = column("leads.tsv")
    own, other = live()
    if args.write:
        rows = classify(g, own & set(g.fde), other, leads)
        near = {c for s in rows for c in g.calls.get(s, ())} | leads
        near |= {s for s in other if s in g.fde and any(p.startswith(OWN) for p in paths(g, s)[0])}
        near |= set(type_users(g, type_names()))
        put("registered.tsv", ["start"], [{"start": hex(s)} for s in sorted(own & set(g.fde))])
        put("frontier.tsv", ["start"], [{"start": hex(s)} for s in sorted(near & other)])
    registered, frontier = column("registered.tsv"), column("frontier.tsv")
    rows = classify(g, registered, frontier, leads)
    out = table(g, rows)
    doc = {"target_sha256": SHA, "classes": summary(out)}
    if args.write:
        put("inventory.tsv", COLUMNS, [r for r in out if r["class"] in BACKED])
        put("candidates.tsv", COLUMNS, [r for r in out if r["class"] not in BACKED])
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
    saved = []
    for name in ("inventory.tsv", "candidates.tsv"):
        with (HERE / name).open() as handle:
            saved += csv.DictReader(handle, delimiter="\t")
    saved.sort(key=lambda r: int(r["start"], 16))
    same = saved == [{k: str(v) for k, v in r.items()} for r in out]
    same &= json.loads((HERE / "records.json").read_text()) == doc
    for name, v in doc["classes"].items():
        print(name, v["functions"], v["bytes"])
    print("functions", len(out), "inventory", "matches" if same else "DIFFERS")
    open_rows = {s for s in rows if s not in registered}
    print("registered since the snapshot: action-wire", len(open_rows & own), "elsewhere", len(open_rows & other))
    print("action-wire windows no longer registered to action-wire:", len(registered - own))
    if args.self_test:
        types = type_names()
        for (s, name), hit in sorted(coverage(g, types).items()):
            if hit >= max(5, len(types[name]) // 2):
                print("variant names", name, hex(s), f"{hit}/{len(types[name])}", rows.get(s, "-"),
                      "callers", ",".join(sorted(hex(c) for c in g.callers_of.get(s, ()))))
        import byte_progress
        live_rows = {w["start"]: w for w in byte_progress.load_registry(ROOT, "research/byte-windows.json")["windows"]
                     if w["target"] == "node115"}
        for s, name in sorted(table_users(g, types).items()):
            w = live_rows.get(s, {})
            print("name slice", name, hex(s), g.fde[s] - s, "registered:", w.get("component", "-"),
                  w.get("dependency", "-"), w.get("id", "-"))
        for name, rejected in controls(g, registered, frontier, leads, rows):
            print("control", name, "rejected" if rejected else "ACCEPTED")
            same &= rejected
    sys.exit(not same)


if __name__ == "__main__":
    main()
