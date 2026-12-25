"""Closed function list of the order book in node #115 (issue 3915).

Same graph and sets as RE-004-node115-fees-function-inventory (registered, own file, read, private callee), and in addition
one row for every other function that had no reviewed window. The binary is read as data and never run.
Usage: python3 inventory.py [--write]
"""
import bisect, collections, csv, gzip, json, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
OWNERS = ROOT / "research/work-items/RE-001-node115-function-owners"
OLD = ROOT / "research/work-items/RE-006-i3915-orderbook-ownership-inventory"
sys.path[:0] = [str(PACKET), str(OWNERS), str(ROOT / "research/work-items/RE-001-node115-fde-component-ownership")]
import decode  # noqa: E402
import ownership  # noqa: E402
from features import Features  # noqa: E402
from groups import GROUPS  # noqa: E402

ME = "orderbook"
CORE = ("l1/src/book/", "l1/src/slab/")
READ_LEADS = {"0x23da5f0", "0x23dafd0", "0x5a305e0", "0x5a33760"}  # rows of read.tsv in the ownership packet
HEAD = "start_va\tend_va\tsize\tset\tnote\n"


def graph():
    """Functions and every caller of each: direct calls, calls through GOT slots, address references and vtables."""
    F = Features(decode.Image(), decode.load())
    at = {v[0] for v in F.vtables}
    refs = collections.defaultdict(set)
    for f in F.functions:
        for _, kind, to in f[5]:
            if to in at:
                refs[to].add(f[0])
    callers = collections.defaultdict(set, {va: set(c) for va, c in F.callers.items()})
    for p, drop, _, _, methods in F.vtables:
        for m in ((drop,) if drop else ()) + methods:
            callers[m] |= refs[p]
    starts = sorted(F.by)
    for start, branches, taken, _, _ in ownership.graph(4)[2]:  # the decoder above does not resolve GOT slots
        for to in branches | taken:
            i = bisect.bisect_right(starts, to) - 1
            if i >= 0 and to < F.by[starts[i]][1] and starts[i] != start:
                callers[starts[i]].add(start)
    callees = collections.defaultdict(set)
    for va, near in callers.items():
        for c in near:
            callees[c].add(va)
    return F, callers, callees


def registry():
    index = json.loads((ROOT / "research/byte-windows.json").read_text())
    windows = list(index["windows"])
    for shard in index["shards"]:
        windows += json.loads((ROOT / shard).read_text())["windows"]
    return {w["start"]: w for w in windows if w["target"] == "node115"}


def read_groups():
    out = {}
    for owner, starts, basis, reason in GROUPS:
        for s in starts.split():
            if int(s, 16) in out:
                raise ValueError("read twice: " + s)
            out[int(s, 16)] = (owner, basis.split(), reason)
    return out


def files(F, va):
    return {p[0] for p in F.locations[va] if p[0] in F.component}


def core(F, va):
    return any(f.startswith(CORE) for f in files(F, va))


def build():
    F, callers, callees = graph()
    reg = {va: w for va, w in registry().items() if va in F.by and w["end"] == F.by[va][1]}
    read = read_groups()
    unequal = {va: reg.pop(va) for va in list(reg) if reg[va].get("comparison_mode") == "extent-mismatch"}
    rows = {va: ("A", w["id"]) for va, w in reg.items() if w["component"] == ME and not w.get("dependency")}
    rows.update({va: ("P", w["id"]) for va, w in unequal.items() if w["component"] == ME and not w.get("dependency")})
    others = [va for va in F.by if va not in reg and va not in rows]
    for va in others:
        if core(F, va):
            rows[va] = ("B", "own-file")
        elif any(core(F, c) for c in callees[va]) and va not in read:
            rows[va] = ("B", "calls-own-file")
        elif va in read and read[va][0] == ME:
            rows[va] = ("M", read[va][2])
        elif hex(va) in READ_LEADS:
            rows[va] = ("M", "read.tsv of RE-006-i3915-orderbook-ownership-inventory")
    changed = True
    while changed:
        changed = False
        for va in others:
            if va not in rows and va not in read and callers[va] and callers[va] <= set(rows) and not F.locations[va]:
                rows[va] = ("C", "private-callee " + " ".join(sorted(hex(c) for c in callers[va])[:3]))
                changed = True
    mine = set(rows)
    owners = gzip.open(OWNERS / "owners.tsv.gz", "rt").read().splitlines()
    head = owners[0].split("\t")
    lead = {int(r.split("\t")[0], 16): dict(zip(head, r.split("\t"))) for r in owners[1:]}
    rest = {}
    with (OLD / "inventory.tsv").open() as stream:
        old = {int(r["start"], 16): r for r in csv.DictReader(stream, delimiter="\t")}
    for va in others:
        if va in mine:
            continue
        related = bool(callers[va] & mine or callees[va] & mine)
        if va in read:
            how = "read:" + read[va][0]
        elif va in unequal:
            how = "registered:" + unequal[va]["component"]
        elif va in old and old[va]["owner"] not in ("unresolved", ME):
            how = "ownership:" + old[va]["class"] + ":" + old[va]["owner"]
        elif not related:
            how = "no-relation:" + lead.get(va, {}).get("owner", "")
        else:
            how = "open:" + lead.get(va, {}).get("owner", "")
        rest[va] = ("-", how)
    # hold-out: how often a reviewed function without any order book relation is orderbook code
    ob = {va for va, w in reg.items() if w["component"] == ME and not w.get("dependency")}
    hold = collections.Counter()
    for va, w in reg.items():
        if not (callers[va] & ob or callees[va] & ob or core(F, va)):
            hold["orderbook" if va in ob else "other"] += 1
    return F, rows, rest, dict(hold)


def summarize(F, rows, rest, hold):
    s = collections.defaultdict(lambda: [0, 0])
    for va, (kind, note) in list(rows.items()) + list(rest.items()):
        key = kind if kind != "-" else "not counted " + note.split(":")[0]
        s[key][0] += 1
        s[key][1] += F.by[va][1] - va
    return {"functions": len(F.by), "without_equal_window": len(rest) + sum(k != "A" for k, _ in rows.values()),
            "by_set": {k: dict(zip(("functions", "bytes"), v)) for k, v in sorted(s.items())},
            "no_relation_hold_out": hold,
            "total_function_windows": {"functions": len(rows), "bytes": sum(F.by[va][1] - va for va in rows),
                                       "registered": sum(k == "A" for k, _ in rows.values())}}


def main():
    F, rows, rest, hold = build()
    summary = summarize(F, rows, rest, hold)
    print(json.dumps(summary, indent=1))
    for va, (_, how) in sorted(rest.items()):
        if how.startswith("open"):
            print(hex(va), F.by[va][1] - va, how)
    stale = [hex(a) for a in read_groups() if a not in rest and a not in rows]
    print("read rows registered since:", stale)
    if "--write" in sys.argv:
        for name, part in (("inventory.tsv", rows), ("others.tsv", rest)):
            (PACKET / name).write_text(HEAD + "".join(
                f"{va:#x}\t{F.by[va][1]:#x}\t{F.by[va][1] - va}\t{k}\t{n}\n" for va, (k, n) in sorted(part.items())))
        (PACKET / "summary.json").write_text(json.dumps(summary, indent=1) + "\n")


if __name__ == "__main__":
    main()
