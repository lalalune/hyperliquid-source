"""RE-001 (#3929): registered node #115 windows whose function references first-party panic Locations
that disagree with the registered owner.

Inputs (read as data; nothing is executed):
  research/work-items/RE-001-node115-fde-component-ownership/location-functions.tsv
      start_va, end_va, components: every #115 unwind range that references a first-party
      core::panic::Location, with the components its source files map to.
  research/byte-windows.json and its shards: the live window registry.

Only whole-function windows (window start and end equal to the tsv range) are joined.
Classes:
  agree               first-party window; the registered component is among the Location components
  other_only          first-party window; its Locations name only other components
  dependency_with_fp  window tagged as dependency; its function references first-party Locations
A Location shows that code from a source file was compiled into the function. Inlining can put a
callee module Location into its caller, so other_only is a candidate list, not a verdict.

  python3 conflicts.py --out conflicts.json   rebuild from the live registry
  python3 conflicts.py --verify               recheck the recorded rows against the pinned tsv
"""
import argparse, collections, hashlib, json, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

ROOT = Path(__file__).resolve().parents[3]
TSV = "research/work-items/RE-001-node115-fde-component-ownership/location-functions.tsv"
CLASSES = ("agree", "other_only", "dependency_with_fp")


def load_tsv():
    loc = {}
    for line in (ROOT / TSV).read_text().splitlines()[1:]:
        if line:
            a, b, c = line.split("\t")
            loc[int(a, 16)] = (int(b, 16), sorted(set(c.split(","))))
    return loc


def registry_rows():
    reg = json.loads((ROOT / "research/byte-windows.json").read_text())
    rows = list(reg["windows"])
    for shard in reg["shards"]:
        rows += json.loads((ROOT / shard).read_text())["windows"]
    return [w for w in rows if w["target"] == "node115"]


def classify(component, dependency, comps):
    if dependency:
        return "dependency_with_fp"
    return "agree" if component in comps else "other_only"


def build():
    loc = load_tsv()
    out = []
    for w in registry_rows():
        hit = loc.get(w["start"])
        if not hit or hit[0] != w["end"]:
            continue
        out.append(dict(id=w["id"], start=hex(w["start"]), end=hex(w["end"]), size=w["end"] - w["start"],
                        component=w["component"], dependency=w.get("dependency"), location_components=hit[1],
                        label=w["label"], cls=classify(w["component"], w.get("dependency"), hit[1])))
    out.sort(key=lambda r: (r["cls"], r["component"], int(r["start"], 16)))
    summary = {}
    for cls in CLASSES:
        rs = [r for r in out if r["cls"] == cls]
        summary[cls] = dict(windows=len(rs), bytes=sum(r["size"] for r in rs))
    pairs = collections.defaultdict(lambda: [0, 0])
    for r in out:
        if r["cls"] != "agree":
            k = "%s %s -> %s" % (r["cls"], r["component"], "+".join(r["location_components"]))
            pairs[k][0] += 1
            pairs[k][1] += r["size"]
    from locfiles import Image
    img = Image()
    for r in out:
        if r["cls"] != "agree":
            r["location_files"] = img.files(int(r["start"], 16), int(r["end"], 16))
    return dict(tsv_sha256=hashlib.sha256((ROOT / TSV).read_bytes()).hexdigest(), tsv_functions=len(loc),
                joined_windows=len(out), summary=summary,
                pairs={k: dict(windows=v[0], bytes=v[1]) for k, v in sorted(pairs.items(), key=lambda kv: (-kv[1][1], kv[0]))},
                rows=[r for r in out if r["cls"] != "agree"])


def verify(path):
    d = json.loads(path.read_text())
    if hashlib.sha256((ROOT / TSV).read_bytes()).hexdigest() != d["tsv_sha256"]:
        sys.exit("tsv digest changed")
    loc = load_tsv()
    for r in d["rows"]:
        s, e = int(r["start"], 16), int(r["end"], 16)
        if s not in loc or loc[s][0] != e or loc[s][1] != r["location_components"]:
            sys.exit("row %s no longer joins the tsv" % r["id"])
        if classify(r["component"], r["dependency"], r["location_components"]) != r["cls"]:
            sys.exit("row %s class mismatch" % r["id"])
    n = collections.Counter(r["cls"] for r in d["rows"])
    for cls in CLASSES[1:]:
        if n[cls] != d["summary"][cls]["windows"]:
            sys.exit("summary mismatch for " + cls)
    print("verified %d rows" % len(d["rows"]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    ap.add_argument("--verify", action="store_true")
    a = ap.parse_args()
    if a.verify:
        verify(Path(__file__).resolve().parent / "conflicts.json")
        return
    d = build()
    if a.out:
        Path(a.out).write_text(json.dumps(d, indent=1, sort_keys=True) + "\n")
    print("joined %d of %d tsv functions" % (d["joined_windows"], d["tsv_functions"]))
    for cls, v in d["summary"].items():
        print("%-20s %5d windows %9d B" % (cls, v["windows"], v["bytes"]))
    for k, v in d["pairs"].items():
        print("%-62s %5d %9d" % (k, v["windows"], v["bytes"]))


if __name__ == "__main__":
    main()
