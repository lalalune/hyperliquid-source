"""Owner corrections for byte windows credited to the Rust libraries (corrections.json).

owners.py --derive   recompute the trait-impl rule and the literals, and require corrections.json to hold exactly those windows
owners.py --apply    edit dependency, component and label of the listed windows in place, keeping each file format
owners.py --check    require the registry to carry the corrected owners and labels
"""
import glob, json, re, runpy, struct, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent; ROOT = HERE.parents[2]; sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
TRAIT = re.compile(r"<(?:&|mut |\[|\()*(?:core|alloc|std)::[^|]*? as (bytes|serde_core)::[\w:]+")
SYMBOL = re.compile(r"_ZN\d+_\$LT\$(?:core|alloc|std)\.\.[A-Za-z0-9_\$\.]*?\$u20\$as\$u20\$(bytes|serde_core)\.\.")
rows = json.loads((HERE / "corrections.json").read_text())
vaults_before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-vaults-binary-inventory/vaults_moves.py"))["before"]  # owners before the moves of that packet

moved_before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-function-owners/moved.py"))["restore"]

def files():
    return [ROOT / "research/byte-windows.json"] + [Path(p) for p in sorted(glob.glob(str(ROOT / "research/byte-windows/*.json")))]

def dump_like(text, doc):
    """Serialise doc in the style of text, or fail if the style is unknown."""
    old = json.loads(text)
    for kw in (dict(separators=(",", ":")), dict(indent=1), dict(indent=2), dict()):
        for asc in (True, False):
            for nl in ("\n", ""):
                if json.dumps(old, ensure_ascii=asc, **kw) + nl == text: return json.dumps(doc, ensure_ascii=asc, **kw) + nl
    raise SystemExit("unknown registry format")

def unique_rows():
    by = {}
    for r in rows:
        if r["id"] in by: raise SystemExit("duplicate correction " + r["id"])
        by[r["id"]] = r
    return by

def apply():
    by = unique_rows(); n = 0; seen = {}
    for f in files():
        text = f.read_text(); doc = json.loads(text); hit = [w for w in doc["windows"] if w["id"] in by]
        for w in hit:
            r = by[w["id"]]; n += 1; seen[w["id"]] = seen.get(w["id"], 0) + 1
            if r["dependency"]: w["dependency"] = r["dependency"]
            else: w.pop("dependency", None)
            w["component"] = r.get("component", w["component"]); w["label"] = r.get("label", w["label"])
        if hit: f.write_text(dump_like(text, doc))
    if set(seen) != set(by) or any(c != 1 for c in seen.values()):
        raise SystemExit("corrections not applied exactly once: " +
                         repr(sorted(set(by) ^ set(seen))[:4]))
    print("applied", n)

def registered():
    out = {}
    for f in files():
        for w in json.loads(f.read_text())["windows"]:
            if w["id"] in out: raise SystemExit("duplicate registered window " + w["id"])
            out[w["id"]] = w
    return out

def corrected(w, r):
    return w.get("dependency") == r["dependency"] and w["label"] == r.get("label", w["label"])

def check():
    # A later placement may supersede a corrected row and keep it as prior_candidate (same id), also with an owner that a recorded move gave it.
    cur = dict((w["id"], w) for w in vaults_before(registered().values()))
    unique_rows()
    bad = [r["id"] for r in rows if r["id"] not in cur or (not corrected(cur[r["id"]], r)
           and not ((cur[r["id"]].get("prior_candidate") or {}).get("id") == r["id"] and corrected(cur[r["id"]]["prior_candidate"], r)
                    and r["dependency"] in (cur[r["id"]].get("dependency"), moved_before([cur[r["id"]]])[0].get("dependency"))))]
    if bad: raise SystemExit(f"{len(bad)} windows carry the old owner, first {bad[0]}")
    print("CHECKED", len(rows), "windows")

def derive():
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes(); S = dict((s["name"], s) for s in sections(node))
    def at(sec, va, n):
        o = S[sec]["offset"] + va - S[sec]["address"]; return node[o:o + n]
    cur = registered(); old = unique_rows(); lit = 0; want = set()
    for w in cur.values():
        # A later placement may relabel a row; the rows it kept as prior_candidate still name the symbol.
        r = old.get(w["id"], dict()); row = w
        while row:
            dep = r.get("old_dependency") or row.get("dependency") or ""; lab = r.get("old_label", row.get("label", ""))
            if w["target"] == "node115" and dep.startswith("rust-") and (TRAIT.search(lab) or SYMBOL.search(lab)): want.add(w["id"])
            row = row.get("prior_candidate")
    for r in rows:
        if "literal" not in r: continue
        body = at(".text", r["start"], r["end"] - r["start"]); i = body.index(b"\x48\x8d\x35"); j = body.index(b"\xba")
        s = at(".rodata", r["start"] + i + 7 + struct.unpack_from("<i", body, i + 3)[0], struct.unpack_from("<I", body, j + 1)[0]).decode()
        if s != r["literal"]: raise SystemExit(r["id"] + " prints " + repr(s))
        lit += 1
    rule = set(r["id"] for r in rows if "literal" not in r)
    if want != rule: raise SystemExit(f"rule selects {len(want)} windows, file lists {len(rule)}: {sorted(want ^ rule)[:4]}")
    print("DERIVED", len(rule), "trait-impl windows and", lit, "literals")

if __name__ == "__main__":
    dict(derive=derive, apply=apply, check=check)[sys.argv[1].lstrip("-")]()
