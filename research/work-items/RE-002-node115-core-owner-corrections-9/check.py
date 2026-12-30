"""Check that each window in owners.json is registered once, in the named shard, tagged rust-core, and that its own
packet records a core::ptr::drop_in_place symbol (Itanium _ZN4core3ptr..drop_in_place or v0 ..4core3ptr13drop_in_place, also with the crate hash portable as C#)
or, failing a symbol, a drop_in_place name, for a record with the same start. Read-only; one line per window."""
import json, re, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
DROP = re.compile(r"^(_ZN4core3ptr[0-9]+drop_in_place|_RINvNtCs[0-9A-Za-z_]+_4core3ptr13drop_in_place|_RINvNtC#4core3ptr13drop_in_place)")


def walk(o, acc):
    if isinstance(o, dict):
        acc.append(o)
        for v in o.values():
            walk(v, acc)
    elif isinstance(o, list):
        for v in o:
            walk(v, acc)


def evidence(packet, start):
    keys = {start, hex(start), str(start)}
    best = None
    for f in sorted((ROOT / "research/work-items" / packet).glob("*.json")):
        acc = []
        walk(json.loads(f.read_text(encoding="utf-8")), acc)
        for o in acc:
            if not any(v in keys for v in o.values() if isinstance(v, (int, str)) and not isinstance(v, bool)):
                continue
            for v in o.values():
                if isinstance(v, str) and DROP.match(v):
                    return "symbol", f.name + ": " + v[:90]
                if isinstance(v, str) and "drop_in_place" in v and best is None:
                    best = ("name", f.name + ": " + v[:90])
    return best or (None, None)


def writer_agrees(packet):
    """Run the packet's census.build_delta on its committed census.json and compare every window's tag with the registry."""
    import importlib.util
    path = ROOT / "research/work-items" / packet / "census.py"
    spec = importlib.util.spec_from_file_location("census_" + packet.replace("-", "_"), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    records = json.loads((path.parent / "census.json").read_text(encoding="utf-8"))["records"]
    produced = {w["id"]: w.get("dependency") for w in mod.build_delta(records, "", "")["windows"]}
    registered = {}
    for f in sorted((ROOT / "research/byte-windows").glob("*.json")):
        for w in json.loads(f.read_text(encoding="utf-8")).get("windows", []):
            if w["id"] in produced:
                registered[w["id"]] = w.get("dependency")
    bad = [i for i in produced if produced[i] != registered.get(i)]
    print("writer", packet, len(produced), "windows", "agree" if not bad else "DISAGREE " + " ".join(bad))
    return len(bad)


def main():
    spec = json.loads((PACKET / "owners.json").read_text(encoding="utf-8"))
    ids = {r["id"]: r for r in spec["corrections"]}
    found = {}
    for f in sorted((ROOT / "research/byte-windows").glob("*.json")):
        for w in json.loads(f.read_text(encoding="utf-8")).get("windows", []):
            if w["id"] in ids:
                found.setdefault(w["id"], []).append((f.name, w))
    bad = 0
    for i, r in ids.items():
        hits = found.get(i, [])
        if len(hits) != 1 or hits[0][0] != r["shard"]:
            print("FAIL", i, "registered", [h[0] for h in hits])
            bad += 1
            continue
        w = hits[0][1]
        kind, text = evidence(r["packet"], w["start"])
        rule = r.get("writer_rule")
        if kind is None and rule and rule["text"] in (ROOT / "research/work-items" / r["packet"] / rule["file"]).read_text(encoding="utf-8"):
            kind, text = "writer-rule", rule["file"] + " selects only: " + rule["text"][:60]
        ok = w.get("dependency") == spec["dependency"] and kind is not None
        bad += not ok
        print("OK  " if ok else "FAIL", hex(w["start"]), w["end"] - w["start"], w.get("dependency"), kind, text)
    for packet in sorted({r["packet"] for r in spec["corrections"]}):
        bad += writer_agrees(packet)
    total = sum(found[i][0][1]["end"] - found[i][0][1]["start"] for i in ids if len(found.get(i, [])) == 1)
    print(f"{len(ids)} windows, {total} bytes, {bad} failures")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
