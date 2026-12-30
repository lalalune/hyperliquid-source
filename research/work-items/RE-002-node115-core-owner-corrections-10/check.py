"""Check corrections-10: each window in owners.json is registered once, in the named shard, with the dependency and
label owners.json gives, and its own packet records, for a record with the same start, a core::ptr::drop_in_place
symbol (rust-core rows) or a drop_in_place symbol of an rmp_serde type (vendored-crates row). Then rerun the two
writers that set these tags in code (global-vote census.build_delta, smallmap-wave5 rebuild.classify) and compare
with the registry. Read-only; one line per window."""
import importlib.util, json, re, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402
DROP = re.compile(r"^(_ZN4core3ptr[0-9]+drop_in_place|_RINvNtCs[0-9A-Za-z_]+_4core3ptr13drop_in_place|_RINvNtC#4core3ptr13drop_in_place)")


def walk(o, acc):
    if isinstance(o, dict):
        acc.append(o)
        for v in o.values():
            walk(v, acc)
    elif isinstance(o, list):
        for v in o:
            walk(v, acc)


def symbol(packet, start, rel=None):
    if isinstance(rel, dict) and rel.get("pointer"):
        o = json.loads((ROOT / rel["path"]).read_text(encoding="utf-8"))
        for k in rel["pointer"][:-1]:
            o = o[k]
        for v in o.values():
            if isinstance(v, str) and DROP.match(v):
                return Path(rel["path"]).name + " (relocation record)", v
    keys = {start, hex(start), str(start)}
    for f in sorted((ROOT / "research/work-items" / packet).glob("*.json")):
        acc = []
        walk(json.loads(f.read_text(encoding="utf-8")), acc)
        for o in acc:
            if any(v in keys for v in o.values() if isinstance(v, (int, str)) and not isinstance(v, bool)):
                for v in o.values():
                    if isinstance(v, str) and DROP.match(v):
                        return f.name, v
    return None, None


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(path.parent))
    spec.loader.exec_module(mod)
    sys.path.pop(0)
    return mod


def registry():
    out = {}
    for f in sorted((ROOT / "research/byte-windows").glob("*.json")):
        for w in json.loads(f.read_text(encoding="utf-8")).get("windows", []):
            out.setdefault(w["id"], []).append((f.name, w))
    return out


def main():
    spec = json.loads((PACKET / "owners.json").read_text(encoding="utf-8"))
    reg = registry()
    bad = 0
    for r in spec["corrections"]:
        hits = reg.get(r["id"], [])
        if len(hits) != 1 or hits[0][0] != r["shard"]:
            print("FAIL", r["id"], "registered", [h[0] for h in hits]); bad += 1; continue
        w, = as_registered([hits[0][1]], r["packet"])  # as that packet registered it; later rows filled its fields
        f, sym = symbol(r["packet"], w["start"], w.get("relocations"))
        if r["dependency"] == "rust-core":
            kind_ok = sym is not None and "rmp_serde" not in sym
        else:
            kind_ok = sym is not None and "rmp_serde" in sym
        ok = kind_ok and w.get("dependency") == r["dependency"] and w.get("label") == r["label"]
        bad += not ok
        print("OK  " if ok else "FAIL", hex(w["start"]), w["end"] - w["start"], w.get("dependency"), f, (sym or "")[:100])
    g = ROOT / "research/work-items/RE-001-foundation-global-vote-iterator"
    census = load(g / "census.py", "gv_census")
    rows = json.loads((g / "census.json").read_text(encoding="utf-8"))["records"]
    for w in census.build_delta(rows, "", "")["windows"]:
        ok = w["dependency"] == reg[w["id"]][0][1]["dependency"] and w["label"] == reg[w["id"]][0][1]["label"]
        bad += not ok
        print("writer census.py", w["id"], w["dependency"], "agree" if ok else "DISAGREE")
    s = ROOT / "research/work-items/RE-001-node115-foundation-smallmap-content-wave5"
    src = (s / "rebuild.py").read_text(encoding="utf-8")
    ns = {}
    body = src[src.index("def classify"):src.index("def registered_starts")]
    exec("from __future__ import annotations\n" + body, ns)
    by_start = {w["start"]: w for hits in reg.values() for _, w in hits}
    n = 0
    for rec in json.loads((s / "records.json").read_text(encoding="utf-8"))["records"]:
        comp, dep, label = ns["classify"](rec["symbol"])
        w = by_start.get(int(rec["start"]))
        if dep is None or w is None or w.get("id", "").find("smallmap-content-w5") < 0:
            continue
        n += 1
        ok = (dep, label) == (rec.get("dependency"), rec.get("label")) and (dep, label + " (" + rec["start_hex"] + ")") == (w.get("dependency"), w.get("label"))
        bad += not ok
        if not ok:
            print("writer classify DISAGREE", rec["start_hex"], dep, label, w.get("dependency"), w.get("label"))
    print("writer rebuild.py classify:", n, "dependency records checked")
    total = sum(reg[r["id"]][0][1]["end"] - reg[r["id"]][0][1]["start"] for r in spec["corrections"] if len(reg.get(r["id"], [])) == 1)
    print(f"{len(spec["corrections"])} windows, {total} bytes, {bad} failures")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
