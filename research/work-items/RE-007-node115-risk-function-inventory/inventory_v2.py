"""inventory_v2.py: extend the RE-007 risk function inventory with every registered risk window.

Candidates: the rows of inventory.tsv plus every node115 window registered under component risk (research/byte-windows.json
and research/byte-windows/*.json) whose start is not an inventory row. Each new candidate is classified from node #115
bytes alone (static reads of the captured file, never executed), with the same evidence kinds verify.py checks:
  confirmed-type      an instruction refers to the derive string of a risk type (the texts of inventory confirmed-type rows),
                      directly or through a RELATIVE slot;
  confirmed-location  an instruction refers to a core::panic::Location whose file is under l1/src/clearinghouse/ or
                      l1/src/spot_clearinghouse/;
  lead-called-only-by-risk  every rel32 caller (direct or through a pointer slot) is a confirmed row;
  lead-risk-among-callers   some caller is a confirmed row;
  registered-only     none of the above: the window label is the only claim.
Windows that are not one complete .eh_frame FDE are reported as partial-extent and not counted as functions.
Dependency-tagged windows and drop glue (label starts with drop_in_place / core::ptr::drop_in_place) are counted
separately, so the reader can apply either treatment.
Run from the repository root. --write rewrites inventory_v2.tsv (pinned in MANIFEST.sha256).
"""
import collections, csv, gzip, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify as V


def windows():
    index = json.loads((V.ROOT / "research/byte-windows.json").read_text())
    rows = [dict(w, _src="research/byte-windows.json") for w in index["windows"]]
    for shard in index["shards"]:
        rows += [dict(w, _src=shard) for w in json.loads((V.ROOT / shard).read_text())["windows"]]
    return [w for w in rows if w.get("target") == "node115"]


def num(v):
    return v if isinstance(v, int) else int(v, 16)


def refs(t, start):
    for site, (end, raw) in sorted(t.instructions(start).items()):
        for i in range(1, len(raw) - 3):
            if site + i + 4 <= end:
                yield site, end + struct.unpack_from("<i", raw, i)[0]


def location(t, ref):
    text_va = t.rel.get(ref)
    if text_va is None:
        return None
    try:
        length, line, col = struct.unpack("<QII", t.read(ref + 8, 16))
        if not 0 < length < 200:
            return None
        path = t.read(text_va, length).decode()
    except (ValueError, UnicodeDecodeError):
        return None
    return f"{path}:{line}:{col}", text_va


def classify(t, start, types, confirmed, callers):
    for site, ref in refs(t, start):
        text_va = ref if ref in types else t.rel.get(ref)
        if text_va in types:
            return "confirmed-type", site, ref, text_va, types[text_va]
    for site, ref in refs(t, start):
        loc = location(t, ref)
        if loc and loc[0].startswith(V.RISK_FILES):
            return "confirmed-location", site, ref, loc[1], loc[0]
    cs = callers.get(start, set()) - {start}
    if cs and cs <= confirmed:
        return "lead-called-only-by-risk", "", "", "", f"callers: {len(cs)}"
    if cs & confirmed:
        return "lead-risk-among-callers", "", "", "", f"callers: {len(cs)}, risk {len(cs & confirmed)}"
    return "registered-only", "", "", "", f"callers: {len(cs)}"


def owners():
    path = V.ROOT / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz"
    try:
        with gzip.open(path, "rt") as f:
            return {int(r["start_va"], 16): (r["owner"], r["rule"]) for r in csv.DictReader(f, delimiter="\t")}
    except (OSError, KeyError):
        return {}


def denominator(rows, table, allw):
    """Split v1 confirmed and lead rows by their current window, and add the v2 rows, as candidate denominator sets."""
    by = collections.defaultdict(list)
    for w in allw:
        by[num(w["start"])].append(w)

    def state(a):
        ws = by.get(a, [])
        if not ws:
            return "open"
        if any(w.get("component") == "risk" and not w.get("dependency") for w in ws):
            return "risk"
        if any(w.get("component") == "risk" for w in ws):
            return "risk-dependency"
        return "other-component"

    cnt = collections.Counter()
    size = collections.Counter()
    for r in rows:
        a = int(r["start_va"], 16)
        if r["status"].startswith("confirmed"):
            g = "v1 confirmed"
        elif r["status"] == "lead-called-only-by-risk":
            g = "v1 lead-called-only-by-risk"
        else:
            continue
        k = (g, state(a))
        cnt[k] += 1
        size[k] += int(r["end_va"], 16) - a
    for r in table:
        k = ("v2 " + r[3], r[4])
        cnt[k] += 1
        size[k] += r[2]
    print("denominator ingredients (set, current state or kind, functions, bytes):")
    for k in sorted(cnt):
        print(" ", k[0], k[1], cnt[k], size[k])
    pick = lambda keys: (sum(cnt[k] for k in keys), sum(size[k] for k in keys))
    strict = [("v1 confirmed", "risk"), ("v1 confirmed", "open"), ("v2 confirmed-location", "first-party")]
    leads = [("v1 lead-called-only-by-risk", "risk"), ("v1 lead-called-only-by-risk", "open"),
             ("v2 lead-called-only-by-risk", "first-party")]
    claimed = [("v2 registered-only", "first-party"), ("v2 lead-risk-among-callers", "first-party")]
    for name, keys in (("A strict: confirmed, not under another component, not dependency-tagged", strict),
                       ("B leads: called only by confirmed risk code, first-party", leads),
                       ("C registry claims: risk label only, first-party", claimed)):
        print(" ", name, *pick(keys))
    a, b, c = pick(strict), pick(leads), pick(claimed)
    print(f"  A {a[0]}; A+B {a[0] + b[0]}; A+B+C {a[0] + b[0] + c[0]} functions")


def main():
    t, rows = V.Target(), V.load()
    own = owners()
    inv = {int(r["start_va"], 16): r for r in rows}
    types = {int(r["text_va"], 16): r["evidence"] for r in rows if r["status"] == "confirmed-type"}
    confirmed = {a for a, r in inv.items() if r["status"].startswith("confirmed")}
    allw = windows()
    risk = collections.defaultdict(list)
    for w in allw:
        if w.get("component") == "risk":
            risk[num(w["start"])].append(w)
    new = {a: ws for a, ws in risk.items() if a not in inv}
    whole = {a: ws for a, ws in new.items() if any(t.fdes.get(a) == num(w["end"]) for w in ws)}
    partial = sorted(set(new) - set(whole))
    out = {}
    pending = dict(whole)
    while True:
        callers = V.reach(t, list(pending))
        changed = False
        for a in sorted(pending):
            c = classify(t, a, types, confirmed, callers)
            out[a] = c
            if c[0].startswith("confirmed") and a not in confirmed:
                confirmed.add(a)
                changed = True
        if not changed:
            break
    table = []
    for a in sorted(out):
        w = next(w for w in whole[a] if t.fdes.get(a) == num(w["end"]))
        label = w.get("label", "")
        kind = "dependency" if w.get("dependency") else ("drop-glue" if "drop_in_place" in label.split("<")[0] else "first-party")
        status, site, ref, text_va, ev = out[a]
        h = lambda v: f"{v:#x}" if isinstance(v, int) else v
        o = own.get(a, ("", ""))
        table.append([f"{a:#x}", f"{t.fdes[a]:#x}", t.fdes[a] - a, status, kind, w["id"], w["_src"], h(site), h(ref), h(text_va), ev, o[0], o[1]])
    stat = collections.defaultdict(lambda: [0, 0])
    for r in table:
        for key in (r[3], r[3] + "/" + r[4]):
            stat[key][0] += 1
            stat[key][1] += r[2]
    print(f"inventory rows {len(rows)}; registered risk windows by start {len(risk)}; outside the inventory {len(new)}")
    print(f"outside, one complete FDE {len(whole)}; partial-extent {len(partial)}:", " ".join(f"{a:#x}" for a in partial))
    for k in sorted(stat):
        print(k, *stat[k])
    old = collections.Counter()
    for a, r in inv.items():
        if r["status"].startswith("confirmed"):
            old["n"] += 1
            old["b"] += int(r["end_va"], 16) - a
    n_old, b_old = old["n"], old["b"]
    nc = [r for r in table if r[3].startswith("confirmed")]
    nl = [r for r in table if r[3] == "lead-called-only-by-risk"]
    print(f"confirmed lower bound: inventory {n_old} ({b_old} B) + new {len(nc)} ({sum(r[2] for r in nc)} B) = "
          f"{n_old + len(nc)} ({b_old + sum(r[2] for r in nc)} B)")
    dep = sum(r[4] == "dependency" for r in nc)
    drop = sum(r[4] == "drop-glue" for r in nc)
    print(f"  of the new confirmed: dependency {dep}, drop-glue {drop}")
    if own:
        mism = collections.Counter((r[3], r[11] or "none") for r in table if r[4] == "first-party" and r[11] != "component:risk")
        print("first-party rows whose RE-001 owner is not component:risk:", sum(mism.values()))
        for k, v in sorted(mism.items()):
            print(" ", k[0], k[1], v)
    else:
        print("owners.tsv.gz not readable (run git lfs pull): owner cross-check skipped")
    print(f"new leads called only by risk: {len(nl)} ({sum(r[2] for r in nl)} B)")
    denominator(rows, table, allw)
    if "--write" in sys.argv:
        with (HERE / "inventory_v2.tsv").open("w", newline="") as f:
            wr = csv.writer(f, delimiter="\t", lineterminator="\n")
            wr.writerow(["start_va", "end_va", "bytes", "status", "kind", "window_id", "registry_file", "site", "ref", "text_va", "evidence", "re001_owner", "re001_rule"])
            wr.writerows(table)


if __name__ == "__main__":
    main()
