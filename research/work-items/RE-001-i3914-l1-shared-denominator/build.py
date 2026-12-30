"""l1-shared function inventory: the live registry joined with the RE-001 owner table.

Usage (repo root): python3 research/work-items/RE-001-i3914-l1-shared-denominator/build.py [--write]
Without --write it rebuilds and compares with the committed inventory.tsv and summary.json.
"""
import gzip
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
OWNERS = ROOT / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz"
COMP = "l1-shared"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402


def load_owners():
    with gzip.open(OWNERS, "rt") as fh:
        head = fh.readline().rstrip("\n").split("\t")
        for line in fh:
            row = dict(zip(head, line.rstrip("\n").split("\t")))
            yield int(row["start_va"], 16), row


WI = ROOT / "research/work-items"
STRONG_GRADES = {"own-location", "field-names", "named-string", "value-constants", "sole-caller-in-file",
                 "same-code-copy", "prior-packet", "field-chain", "static-reader"}
USER_GRADES = {"sole-caller-owned": ("O",), "callers-owned": ("A", "UP"), "private-callee": ("SH",)}


def tsv_rows(path):
    lines = path.read_text(encoding="utf-8").splitlines()
    head = lines[0].split("\t")
    return [dict(zip(head, line.split("\t"))) for line in lines[1:] if line]


def packet_evidence():
    """Starts that an ownership packet ties to l1-shared by type, field, string or Location evidence."""
    ev = {}
    for r in tsv_rows(WI / "RE-008-node115-consensus-owner-corrections/windows.tsv"):
        if r["new_component"] == COMP:
            ev[int(r["start"], 16)] = "RE-008 type family " + r["family"]
    for r in tsv_rows(WI / "RE-001-node115-raw-signature-tracker-owner/writers.tsv"):
        ev[int(r["start_va"], 16)] = "RawSignatureTracker writer (raw-signature-tracker-owner)"
    for r in tsv_rows(WI / "RE-001-i3914-l1-shared-residual-ownership/verdicts.tsv"):
        if r["owner"] == COMP and r["grade"] in STRONG_GRADES:
            ev[int(r["start_va"], 16)] = "residual-ownership " + r["grade"]
    return ev


def sole_callers():
    """Residual-ownership verdicts that rest on who uses the function: start -> (grade, users, how many must be tied).

    sole-caller-owned and callers-owned need every user tied (the last one of a chain, anchor UP). private-callee needs
    one tied function among the other users of the callee.
    """
    out = {}
    for r in tsv_rows(WI / "RE-001-i3914-l1-shared-residual-ownership/verdicts.tsv"):
        if r["owner"] != COMP or r["grade"] not in USER_GRADES:
            continue
        (anchor,) = [a for a in r["anchors"].split() if a.split(":")[0] in USER_GRADES[r["grade"]]]
        kind, _, rest = anchor.partition(":")
        users = rest.split(":")[-1] if kind in ("UP", "SH") else rest
        out[int(r["start_va"], 16)] = (r["grade"], [int(x, 16) for x in users.split("+")], any if kind == "SH" else all)
    return out


def reviewed_elsewhere():
    """Starts that the residual-ownership packet gives to another owner (a component or a dependency)."""
    out = {}
    for r in tsv_rows(WI / "RE-001-i3914-l1-shared-residual-ownership/verdicts.tsv"):
        if r["owner"] not in (COMP, "unresolved"):
            out[int(r["start_va"], 16)] = "residual-ownership %s (%s)" % (r["owner"], r["grade"])
    return out


def copy_source(w):
    """Source window id of an automatic exact or differing-callee copy, from its label."""
    for lead in ("exact copy of ", "same compiled body as "):
        if w["id"].startswith(("node115-xcopy-", "node115-dcopy-")) and w.get("label", "").startswith(lead):
            return w["label"][len(lead):].split()[0]
    return None


def build():
    reg = bp.load_registry(ROOT)
    live = {}
    for w in reg["windows"]:
        if w.get("target") == "node115" and w.get("comparison_mode", "offset-aligned") == "offset-aligned":
            live.setdefault(w["start"], []).append(w)
    owners = dict(load_owners())
    evidence = packet_evidence()
    elsewhere = reviewed_elsewhere()
    by_id = {w["id"]: w for ws in live.values() for w in ws}

    def tied_here(va):
        """The caller counts only when it is itself proved here, or packet-proved, or a copy of such a window."""
        o = owners.get(va)
        if o and o["class"] == "proved" and o["owner"] == "component:" + COMP:
            return True
        if va in evidence:
            return True
        return any(src in by_id and by_id[src]["start"] in evidence
                   for src in (copy_source(w) for w in live.get(va, []) if w["component"] == COMP))

    pending = sole_callers()
    while True:
        done = {va: (grade, [u for u in users if tied_here(u)]) for va, (grade, users, enough) in pending.items()
                if enough(tied_here(u) for u in users)}
        if not done:
            break
        for va, (grade, tied) in done.items():
            word = "only referrer" if grade == "sole-caller-owned" else "tied users"
            evidence[va] = "residual-ownership %s (%s %s)" % (grade, word, "+".join("%#x" % u for u in tied))
            del pending[va]
    starts = set()
    for va, row in owners.items():
        if row["owner"] == "component:" + COMP:
            starts.add(va)
    for va, ws in live.items():
        if any(w["component"] == COMP for w in ws):
            starts.add(va)
    rows = []
    for va in sorted(starts):
        o = owners.get(va)
        ws = live.get(va, [])
        mine = [w for w in ws if w["component"] == COMP]
        w = mine[0] if mine else (ws[0] if ws else None)
        size = int(o["size"]) if o else w["end"] - w["start"]
        owner = o["owner"] if o else "absent"
        dep = (w or {}).get("dependency", "")
        ev = evidence.get(va, "")
        src = copy_source(w) if w else None
        if not ev and src in by_id and by_id[src]["start"] in evidence:
            ev = "copy of %#x: " % by_id[src]["start"] + evidence[by_id[src]["start"]]
        if w is not None and w["end"] - w["start"] != size:
            state = "extent-mismatch"
        elif dep:
            state = "registered-with-dependency-tag"
        elif owner != "component:" + COMP and not (ev and (o or {}).get("class") != "proved" and w is not None
                                                     and w["component"] == COMP):
            state = "registered-here-owned-elsewhere"
        elif o["class"] != "proved" and va in elsewhere and (w is None or w["component"] != COMP):
            state, ev = "reviewed-owned-elsewhere", elsewhere[va]
        elif w is not None and w["component"] != COMP and o["rule"] == "registered-claim":
            state = "registered-claim-moved-out"
        elif w is not None and w["component"] != COMP:
            state = "owned-here-registered-elsewhere"
        elif o["class"] == "proved":
            state = "proved-compared" if w else "proved-uncompared"
        elif ev:
            state = "packet-proved-compared" if w else "packet-proved-uncompared"
        else:
            state = "lead-compared" if w else "lead-uncompared"
        rows.append({
            "start": "%#x" % va, "size": size, "state": state,
            "owner_class": o["class"] if o else "", "owner": owner, "rule": o["rule"] if o else "",
            "window": w["id"] if w else "", "registered_component": w["component"] if w else "",
            "dependency": dep, "packet_evidence": ev,
        })
    summary = {}
    for r in rows:
        s = summary.setdefault(r["state"], {"functions": 0, "bytes": 0})
        s["functions"] += 1
        s["bytes"] += r["size"]
    first_party = [r for r in rows if r["state"] in ("proved-compared", "proved-uncompared", "packet-proved-compared",
                                                    "packet-proved-uncompared", "lead-compared", "lead-uncompared",
                                                    "owned-here-registered-elsewhere")]
    proved = [r for r in first_party if r["owner_class"] == "proved" or r["state"].startswith("packet-proved")]
    out = {
        "component": COMP,
        "owners_table": "research/work-items/RE-001-node115-function-owners/owners.tsv.gz",
        "owners_table_sha256": bp.digest(OWNERS.read_bytes()),
        "states": dict(sorted(summary.items())),
        "first_party_lower_bound": {"functions": len(proved), "bytes": sum(r["size"] for r in proved)},
        "first_party_upper_bound": {"functions": len(first_party), "bytes": sum(r["size"] for r in first_party)},
        "open_leads": {"functions": len(first_party) - len(proved), "bytes": sum(r["size"] for r in first_party) - sum(r["size"] for r in proved)},
    }
    cols = list(rows[0])
    tsv = "\t".join(cols) + "\n" + "".join("\t".join(str(r[c]) for c in cols) + "\n" for r in rows)
    return tsv, json.dumps(out, indent=2) + "\n"


def main():
    tsv, summ = build()
    if "--write" in sys.argv:
        (PACKET / "inventory.tsv").write_text(tsv, encoding="utf-8")
        (PACKET / "summary.json").write_text(summ, encoding="utf-8")
    else:
        assert (PACKET / "inventory.tsv").read_text(encoding="utf-8") == tsv, "inventory.tsv differs from a rebuild"
        assert (PACKET / "summary.json").read_text(encoding="utf-8") == summ, "summary.json differs from a rebuild"
    print(summ, end="")


if __name__ == "__main__":
    main()
