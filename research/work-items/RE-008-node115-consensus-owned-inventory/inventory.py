"""Classify the functions that could belong to consensus in node #115. See README.md.

The class of a row depends on the image and on frontier.tsv and registered.tsv, the
registry state at --write time. Later registrations are reported, not treated as errors.
"""
import argparse
import bisect
import csv
import gzip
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
OWN = "node/src/consensus/"
SHARED = ("base/src/", "net_utils/src/", "global_constants/src/", "bincode_fork/src/", "db/src/")
FIRST = re.compile(r"(?:^|/)((?:l1|node|base|net_utils|info_server|evm_rpc|db|bincode_fork|global_constants)/src/.+\.rs)$")
BACKED = ("registered", "source-path", "type-strings", "emulated-entry", "pool-literal", "std-inlined", "decided-consensus")  # inventory.tsv; tools/catalogue.py counts it as module scope
UNDECIDED = ("caller-only", "lead", "library-instance", "lead-library")
STD_CALLEES = 3  # distinct registered first-party consensus callees a std-inlined row must call
COVER = 0.9  # share of a consensus type's variant names, or of its field names, a function must reference
COLUMNS = ["start", "end", "size", "class", "sources", "consensus_callers", "other_callers"]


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


def sysroot_only(g, start):
    """True when every non-first-party panic Location of the function is a Rust sysroot path (/rustc/<commit>/library/)."""
    texts = []
    for t in g.refs(start)[1]:
        blob = g.read(t, 24) if t in g.rel and t + 8 not in g.rel else b""
        n = int.from_bytes(blob[8:16], "little")
        text = g.read(g.rel[t], n).decode("latin1") if len(blob) == 24 and 4 < n < 200 else ""
        if text.endswith(".rs") and not (FIRST.search(text) and "z_vendor" not in text and "z_forks" not in text):
            texts.append(text)
    return bool(texts) and all(t.startswith("/rustc/") and "/library/" in t for t in texts)


def locations(g, start):
    """Distinct (file, line) panic Locations of one function: (in consensus files, in other first-party files)."""
    own, other = set(), set()
    for t in g.refs(start)[1]:
        blob = g.read(t, 24) if t in g.rel and t + 8 not in g.rel else b""
        n = int.from_bytes(blob[8:16], "little")
        text = g.read(g.rel[t], n).decode("latin1") if len(blob) == 24 and 4 < n < 200 else ""
        m = FIRST.search(text)
        if m and "z_vendor" not in text and "z_forks" not in text:
            key = (m.group(1), int.from_bytes(blob[16:20], "little"))
            (own if key[0].startswith(OWN) else other if not key[0].startswith(SHARED) else set()).add(key)
    return len(own), len(other)


def type_names():
    with (HERE / "types.tsv").open() as handle:
        rows = list(csv.DictReader(handle, delimiter="\t"))
    names = {r["type"]: r["names"].split(",") for r in rows}
    return {**names, **{r["type"] + " fields": r["fields"].split(",") for r in rows}}


def coverage(g, types):
    """(function, type) -> how many of the type's variant (or field) names its .rodata operands start with."""
    ro, off, size = g.sec[".rodata"]
    hits = {}
    for s, targets in g.ro_users.items():
        text = [g.raw[off + t - ro:off + t - ro + 48] for t in targets]
        for name, names in types.items():
            hit = sum(any(x.startswith(n.encode()) for x in text) for n in names)
            if hit:
                hits[s, name] = hit
    return hits


def type_users(g, types):
    """Functions whose .rodata operands start with at least COVER of one type's variant names."""
    return {s: name for (s, name), hit in coverage(g, types).items() if hit >= COVER * len(types[name])}


def emulated(g):
    """Entry points that a committed consensus emulation packet executes, checked against its verify.py."""
    import importlib.util
    out = {}
    with (HERE / "emulated.tsv").open() as handle:
        for r in csv.DictReader(handle, delimiter="\t"):
            start, end = int(r["start"], 16), int(r["end"], 16)
            path = ROOT / "research/work-items" / r["packet"] / "verify.py"
            spec = importlib.util.spec_from_file_location("emulated_" + r["constant"].lower(), path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            if getattr(mod, r["constant"]) != start or getattr(mod, r["constant"] + "_END") != end or g.fde.get(start) != end:
                raise SystemExit(f"emulated.tsv row {r['start']} does not match {r['packet']}")
            out[start] = r["packet"]
    return out


def proved_elsewhere():
    """Starts that the RE-001 owner table marks proved for an owner other than consensus."""
    path = ROOT / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz"
    with gzip.open(path, "rt") as handle:
        return {int(r["start_va"], 16): r["owner"] + " " + r["rule"] for r in csv.DictReader(handle, delimiter="\t")
                if r["class"] == "proved" and r["owner"] != "component:consensus"}


def linked(g, registered, path=None):
    """Rows of linked.tsv: an undecided start called at an absolute site inside a registered consensus window, where
    that window's packet links a symbol of another crate there (its offline.log has the line verbatim, with the site or
    the caller and offset, and the target). Checked against the call bytes of node 115, the log, and a <crate>/src/
    path in the image; the owner is the crate's registry owner, stated in linked.tsv."""
    base, off, _ = g.sec[".text"]
    out = {}
    with (path or HERE / "linked.tsv").open() as handle:
        for r in csv.DictReader(handle, delimiter="\t"):
            start, site = int(r["start"], 16), int(r["site"], 16)
            rel = int.from_bytes(g.raw[off + site - base:off + site - base + 4], "little", signed=True)
            caller = g.starts[bisect.bisect_right(g.starts, site) - 1]
            words = r["line"].split()
            here = words[0] == hex(site) or (words[0] == hex(caller) and words[1] == hex(site - caller))
            log = (ROOT / "research/work-items" / r["packet"] / "offline.log").read_text(errors="replace").splitlines()
            if (site + 4 + rel != start or caller not in registered or site >= g.fde[caller] or not here
                    or r["start"] not in words or r["line"] not in log or r["crate"] + ".." not in r["line"]
                    or (r["crate"] + "/src/").encode() not in g.raw):
                raise SystemExit(f"linked.tsv row {r['start']} does not hold")
            out[start] = r["owner"]
    return out


def decided(g, rows, frontier, table=None):
    """Leads settled by hand in decisions.tsv. A consensus decision holds only if every caller is a consensus row or
    another consensus decision, apart from the callers it lists; a decision for another owner holds only if each caller
    it lists is a direct caller that is registered elsewhere or names a first-party file outside consensus."""
    if table is None:
        with (HERE / "decisions.tsv").open() as handle:
            table = list(csv.DictReader(handle, delimiter="\t"))
    ours = {int(r["start"], 16) for r in table if r["decision"] == "consensus"}
    backed = {s for s, c in rows.items() if c in BACKED or c == "caller-only"} | ours
    out = {}
    for r in table:
        start, listed = int(r["start"], 16), {int(x, 16) for x in r["other_callers"].split()}
        callers = g.callers_of.get(start, set())
        if start in ours:
            ok = bool(callers) and callers - listed <= backed and listed <= callers and not listed & backed
        else:
            ok = bool(listed) and listed <= callers and all(
                c in frontier or any(not p.startswith((OWN,) + SHARED) for p in paths(g, c)[0]) for c in listed)
        if not ok:
            raise SystemExit(f"decisions.tsv row {r['start']} does not hold")
        if rows.get(start) in ("lead", "lead-library"):  # a rule above may place the row first
            out[start] = "decided-consensus" if start in ours else "decided-elsewhere"
    return out


def pool_literals(g, rows):
    """Undecided rows with a .rodata literal no other function takes, whose nearest literals on both sides (skipping
    the row's own) are taken only by backed consensus rows: the literal sits inside a consensus string pool."""
    users = dict()
    for src, targets in g.ro_users.items():
        for t in targets:
            users.setdefault(t, set()).add(src)
    keys = sorted(users)
    backed = {s for s, c in rows.items() if c in BACKED}
    out = dict()
    for s in sorted(r for r, c in rows.items() if c in ("caller-only", "lead")):
        mine = {s}
        for t in sorted(g.ro_users.get(s, ())):
            if users[t] != mine:
                continue
            i = bisect.bisect_left(keys, t)
            lo, hi = i - 1, i + 1
            while lo >= 0 and users[keys[lo]] <= mine:
                lo -= 1
            while hi < len(keys) and users[keys[hi]] <= mine:
                hi += 1
            if lo >= 0 and hi < len(keys) and users[keys[lo]] <= backed and users[keys[hi]] <= backed:
                out[s] = (t, keys[lo], keys[hi])
                break
    return out


DEPTH = 5  # caller levels walked above a lead


def ancestry(g, start, consensus, frontier, depth=DEPTH):
    """Walk callers of a lead through unregistered, unsourced functions. Stops at consensus rows or consensus panic
    paths ("consensus"), at other registered windows or other first-party panic paths ("elsewhere"). Returns
    "elsewhere" only when every branch stopped outside consensus within the depth limit; else None or "consensus"."""
    seen, level, hits = {start}, [start], set()
    for _ in range(depth):
        nxt = []
        for f in level:
            for c in sorted(g.callers_of.get(f, ())):
                if c in seen:
                    continue
                seen.add(c)
                first = paths(g, c)[0]
                if c in consensus or any(p.startswith(OWN) for p in first):
                    return "consensus"
                if c in frontier or any(not p.startswith(SHARED) for p in first):
                    hits.add(c)
                else:
                    nxt.append(c)
        level = nxt
        if not level:
            break
    return "elsewhere" if hits and not level else None


def classify(g, registered, frontier, leads, types=None, generics=None, proved=None, entries=None, pools=True, links=None, decisions=None):
    """registered: consensus windows. frontier: other registered starts. leads: extra rows to place."""
    users = sorted({s for t in g.data_users if t in g.rel for s in g.data_users[t]})
    source = {s for s in users if any(p.startswith(OWN) for p in paths(g, s)[0])}
    rows = {s: "registered" for s in registered}
    for s in source - set(rows) - frontier:
        own_only = all(p.startswith((OWN,) + SHARED) for p in paths(g, s)[0])
        rows[s] = "source-path" if own_only else "mixed-source"
    for s in [s for s, c in rows.items() if c == "mixed-source"]:
        own_n, other_n = locations(g, s)
        if other_n > own_n and not g.callers_of.get(s, set()) & set(rows):
            rows[s] = "inlined-into-other"
    grown = {s for s, c in rows.items() if c != "inlined-into-other"}
    while True:
        new = {}
        reach = {c for s in grown for c in g.calls.get(s, ())} | leads
        for s in reach - grown - frontier:
            callers = g.callers_of.get(s, set())
            first, library = paths(g, s)
            if callers and callers.issubset(grown) and all(p.startswith((OWN, "base/src/")) for p in first):
                new[s] = "library-instance" if library else "base-instance" if first else "caller-only"
        if not new:
            break
        rows.update(new)
        grown |= set(new)
    for s in [s for s, c in rows.items() if c == "library-instance"]:
        if len(g.calls.get(s, set()) & registered) >= STD_CALLEES and sysroot_only(g, s):
            rows[s] = "std-inlined"
    for s in leads - set(rows) - frontier:
        first, library = paths(g, s)
        other = [p for p in first if not p.startswith((OWN,) + SHARED)]
        rows[s] = "other-source" if other else "lead-library" if library else "lead"
    for s in set(type_users(g, types or type_names())) - frontier:
        first, _ = paths(g, s)
        if rows.get(s, "caller-only") in UNDECIDED and all(p.startswith((OWN,) + SHARED) for p in first):
            rows[s] = "type-strings"
    entries = emulated(g) if entries is None else entries
    for s in [s for s, c in rows.items() if c in ("caller-only", "lead") and s in entries]:
        rows[s] = "emulated-entry"
    helpers = generics if generics is not None else column("generics.tsv")
    for s in [s for s, c in rows.items() if c in ("caller-only", "lead") and g.calls.get(s, set()) & helpers]:
        rows[s] = "generic-instance"
    for s in [s for s, c in rows.items() if c == "lead"]:
        callers = g.callers_of.get(s, set())
        if callers and callers <= frontier:
            rows[s] = "callers-elsewhere"
    proved = proved_elsewhere() if proved is None else proved
    for s in [s for s, c in rows.items() if c in ("caller-only", "lead") and s in proved]:
        rows[s] = "owner-table"
    links = linked(g, registered) if links is None else links
    for s in [s for s, c in rows.items() if c in ("caller-only", "lead") and s in links]:
        rows[s] = "linked-elsewhere"
    for s in pool_literals(g, rows) if pools else ():
        rows[s] = "pool-literal"
    consensus = {s for s, c in rows.items() if not c.startswith(("lead", "other", "inlined", "callers-elsewhere"))}
    for s in [s for s, c in rows.items() if c == "lead"]:
        if ancestry(g, s, consensus, frontier) == "elsewhere":
            rows[s] = "ancestors-elsewhere"
    rows.update(decided(g, rows, frontier, decisions))
    return rows


def table(g, rows):
    grown = {s for s, c in rows.items() if not c.startswith(("lead", "other", "inlined", "ancestors", "decided-elsewhere"))}
    out = []
    for s in sorted(rows):
        callers = g.callers_of.get(s, set())
        out.append({"start": hex(s), "end": hex(g.fde[s]), "size": g.fde[s] - s, "class": rows[s],
                    "sources": ",".join(sorted(p for p in paths(g, s)[0])),
                    "consensus_callers": len(callers & grown), "other_callers": len(callers - grown)})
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
    probe = next(s for s in sorted(rows) if rows[s] == "source-path")
    inner = next(s for s in sorted(rows) if rows[s] == "caller-only")
    outside = next(s for s in g.starts if s not in rows and s not in frontier)
    yield "dropped window", classify(g, registered - {min(registered)}, frontier, leads) != rows
    yield "window registered elsewhere", classify(g, registered, frontier | {probe}, leads) != rows
    other = copy(g)
    other.callers_of = {**g.callers_of, inner: g.callers_of[inner] | {outside}}
    yield "caller outside consensus", classify(other, registered, frontier, leads).get(inner) != rows[inner]
    if "generic-instance" in rows.values():
        yield "generic helper withheld", classify(g, registered, frontier, leads, generics=set()) != rows
    else:
        helper = min(column("generics.tsv"))
        hooked = copy(g)
        hooked.calls = {**g.calls, inner: g.calls.get(inner, set()) | {helper}}
        moved = classify(hooked, registered, frontier, leads)
        yield "generic helper withheld", (moved.get(inner) == "generic-instance"
                                          and classify(hooked, registered, frontier, leads, generics=set()) == rows)
    yield "variant names withheld", classify(g, registered, frontier, leads, {"none": ["\0"]}) != rows
    mixed = next(s for s in sorted(rows) if rows[s] == "inlined-into-other")
    called = copy(g)
    called.callers_of = {**g.callers_of, mixed: g.callers_of.get(mixed, set()) | {min(registered)}}
    yield "consensus caller of inlined row", classify(called, registered, frontier, leads).get(mixed) != rows[mixed]
    lead = next(s for s in sorted(rows) if rows[s] == "callers-elsewhere")
    yield "lead caller unregistered", classify(g, registered, frontier - {min(g.callers_of[lead])}, leads).get(lead) != rows[lead]
    far = next(s for s in sorted(rows) if rows[s] == "ancestors-elsewhere")
    linked_in = copy(g)
    linked_in.callers_of = {**g.callers_of, far: g.callers_of.get(far, set()) | {min(registered)}}
    yield "consensus ancestor of a far lead", classify(linked_in, registered, frontier, leads).get(far) != rows[far]
    std = next(s for s in sorted(rows) if rows[s] == "std-inlined")
    fewer = copy(g)
    keep = sorted(g.calls[std] & registered)[:STD_CALLEES - 1]
    fewer.calls = {**g.calls, std: (g.calls[std] - registered) | set(keep)}
    yield "std-inlined row with fewer consensus callees", classify(fewer, registered, frontier, leads).get(std) != "std-inlined"
    yield "owner table withheld", classify(g, registered, frontier, leads, proved={}) != rows
    if "emulated-entry" in rows.values():
        yield "emulation list withheld", classify(g, registered, frontier, leads, entries={}) != rows
    else:
        yield "emulation list withheld", classify(g, registered, frontier, leads, entries={inner: "probe"}).get(inner) == "emulated-entry"
    yield "linked table withheld", classify(g, registered, frontier, leads, links={}) != rows
    yield "decisions withheld", classify(g, registered, frontier, leads, decisions=[]) != rows
    yield "pool literals withheld", classify(g, registered, frontier, leads, pools=False) != rows


def column(name):
    with (HERE / name).open() as handle:
        return {int(r["start"], 16) for r in csv.DictReader(handle, delimiter="\t")}


def live():
    import byte_progress
    own, other = set(), set()
    for w in byte_progress.load_registry(ROOT, "research/byte-windows.json")["windows"]:
        if w["target"] == "node115":
            (own if w["component"] == "consensus" and not w.get("dependency") else other).add(w["start"])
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
    ap.add_argument("--std-rows", action="store_true", help="print the std-inlined evidence of every library-instance and std-inlined row")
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
        level = set(leads)
        for _ in range(DEPTH):
            level = {c for s in level for c in g.callers_of.get(s, ())} - near
            near |= level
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
    print("registered since the snapshot: consensus", len(open_rows & own), "elsewhere", len(open_rows & other))
    print("consensus windows no longer registered to consensus:", len(registered - own))
    if args.std_rows:
        for s in sorted(x for x, c in rows.items() if c in ("library-instance", "std-inlined")):
            cc = sorted(g.calls.get(s, set()) & registered)
            print(hex(s), hex(g.fde[s]), rows[s], "consensus_callees", len(cc), "sysroot_only", sysroot_only(g, s),
                  "callers", ",".join(sorted(hex(c) for c in g.callers_of.get(s, ()))), "callees", ",".join(hex(c) for c in cc))
    if args.self_test:
        types = type_names()
        for (s, name), hit in sorted(coverage(g, types).items()):
            if hit >= 5:
                print("variant names", name, hex(s), f"{hit}/{len(types[name])}", rows.get(s, "-"),
                      "callers", ",".join(sorted(hex(c) for c in g.callers_of.get(s, ()))))
        for helper in sorted(column("generics.tsv")):
            users = g.callers_of.get(helper, set())
            print("generic", hex(helper), "callers", len(users), "undecided rows", sum(rows.get(u) == "generic-instance" for u in users),
                  "registered elsewhere", len(users & frontier), "registered consensus", len(users & registered))
        for name, rejected in controls(g, registered, frontier, leads, rows):
            print("control", name, "rejected" if rejected else "ACCEPTED")
            same &= rejected
    sys.exit(not same)


if __name__ == "__main__":
    main()
