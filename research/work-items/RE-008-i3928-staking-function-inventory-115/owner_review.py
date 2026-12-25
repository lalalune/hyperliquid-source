#!/usr/bin/env python3
"""Owner review of inventory set A rows whose owners-table owner is not staking.

For each such row, find the registered window, follow copy/twin links to the
window whose compiled body it reuses, and read the compiled symbol recorded in
that window evidence record. Writes owner-review.tsv. Repo-relative, read-only.
"""
import csv, glob, json, re, sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PKT = Path(__file__).resolve().parent

W = {}
for f in sorted(glob.glob(str(ROOT / "research/byte-windows/*.json"))):
    d = json.load(open(f)); ws = d["windows"] if isinstance(d, dict) else d
    for w in ws:
        if isinstance(w, dict) and w.get("target") == "node115":
            W.setdefault(w["start"], []).append(w)
cache = {}

def record(w):
    r = w.get("relocations")
    if not isinstance(r, dict) or "pointer" not in r:
        return None
    p = r["path"]
    if p not in cache:
        try: cache[p] = json.load(open(ROOT / p))
        except Exception: cache[p] = None
    d = cache[p]
    for k in r["pointer"][:-1]:
        try: d = d[k]
        except Exception: return None
    return d

def resolve(w, depth=0):
    """Return (origin_start, symbol-or-None)."""
    r = record(w)
    if depth < 4:
        nxt = None
        if isinstance(r, dict):
            for k in ("origin_start", "twin_start", "source_start"):
                o = r.get(k)
                if isinstance(o, str): o = int(o, 16)
                if isinstance(o, int) and o != w["start"] and o in W: nxt = o; break
        if nxt is None:
            m = re.search(r"\(0x([0-9a-f]+)\)", w.get("label", ""))
            if m and int(m.group(1), 16) != w["start"] and int(m.group(1), 16) in W and not (isinstance(r, dict) and r.get("symbol")):
                nxt = int(m.group(1), 16)
        if nxt is not None:
            return resolve(W[nxt][0], depth + 1)
    sym = r.get("symbol") if isinstance(r, dict) else None
    return w["start"], sym

def readable(s):
    if not s: return ""
    for a, b in (("$LT$", "<"), ("$GT$", ">"), ("$u20$", " "), ("$C$", ","), ("..", "::")):
        s = s.replace(a, b)
    return re.sub(r"17h[0-9a-f]{16}E$", "", s)

SETTLED = set(int(r["start"], 16) for r in csv.DictReader(open(PKT.parent / "RE-008-i3928-staking-type-owner-chains-115/settled.tsv"), delimiter=chr(9)))


_callers = None


def staking_callers_only(start):
    """Every caller (direct, address-taken, vtable) of start is a registered staking window; returns the callers."""
    global _callers
    if _callers is None:
        sys.path.insert(0, str(PKT))
        import inventory
        _callers = inventory.F_and_callers()[1]
    cs = sorted(_callers.get(start, ()))
    ok = bool(cs) and all(any(x.get("component") == "staking" for x in W.get(c, [])) for c in cs)
    return cs if ok else None


def decide(sym, label, owner, rule, start=None):
    s = readable(sym)
    if start in SETTLED:
        return "keep", "caller graph closes at staking own-type roots (RE-008-i3928-staking-type-owner-chains-115)"
    if "Owner from this copy\x27s own callers" in label:
        return "keep", "copy rule: registered under the owner of its own callers; owners-table owner is the source window claim"
    if owner.startswith("component:") and rule in ("type-unsettled", "registered-claim"):
        cs = staking_callers_only(start)
        if cs:
            return "keep", "every caller is a registered staking window (" + ", ".join(hex(c) for c in cs) + "); owners-table owner is a claim"
        return "open", "owners table names another component by type or claim (type owner unsettled; not moved here)"
    if re.search(r"impl serde_core::(ser::Serialize|de::Deserialize) for", s) or "as serde_core::de::Visitor>" in s:
        return "keep", "derive-generated serde impl/visitor of a first-party type (serde code only inlined)"
    if "drop_in_place" in s or "drop_in_place" in label:
        return "keep", "drop glue of a first-party type (CStaking / L1Map / L1Set)"
    return "keep", "first-party function rebuild per label; owners-table owner is a lead from library Locations or callers"

rows = []
inv = PKT / "inventory.tsv"
for row in csv.DictReader(open(inv), delimiter="\t"):
    if row["set"] != "A" or row["owners_owner"] == "component:staking":
        continue
    s = int(row["start_va"], 16)
    w = next((x for x in W.get(s, []) if x.get("component") == "staking"), (W.get(s) or [None])[0])
    if w is None:
        rows.append([row["start_va"], row["size"], row["owners_owner"], row["owners_rule"], "", "", "", "missing", "window not in registry"]); continue
    o, sym = resolve(w)
    dec, why = decide(sym, w.get("label", ""), row["owners_owner"], row["owners_rule"], s)
    rows.append([row["start_va"], row["size"], row["owners_owner"], row["owners_rule"], w.get("component", ""), w.get("dependency") or "",
                 "" if o == s else hex(o), readable(sym) or w.get("label", "")[:120], dec + ": " + why])
hdr = ["start_va", "size", "owners_owner", "owners_rule", "registry_component", "registry_dependency", "body_origin", "compiled_symbol_or_label", "decision"]
out = PKT / "owner-review.tsv"
with open(out, "w") as f:
    f.write("\t".join(hdr) + "\n")
    for r in rows: f.write("\t".join(r) + "\n")
c = Counter((r[8].split(":")[0], r[8].split(": ", 1)[1].split(" (")[0].split(";")[0]) for r in rows)
print("rows", len(rows), "bytes", sum(int(r[1]) for r in rows))
for k, v in sorted(c.items()): print(v, k[0], k[1])
sys.exit(0)
