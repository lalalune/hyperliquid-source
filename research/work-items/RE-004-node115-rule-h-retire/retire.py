#!/usr/bin/env python3
"""RE-004: move the assets twin windows that check.py marks different out of the byte-window registry.

Reads verdicts.json (check.py --json), removes every window with "different": true from the shard or
inline list that holds it, and appends the full removed record to retired.json. Site classes of
records already in retired.json are refreshed from verdicts.json. Running it again changes nothing
once the windows are gone. Usage: retire.py [--dry-run]
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in (HERE, *HERE.parents) if (p / "tools/byte_progress.py").is_file())
REG = ROOT / "research/byte-windows.json"


def main():
    dry = "--dry-run" in sys.argv
    verdicts = {v["id"]: v for v in json.loads((HERE / "verdicts.json").read_text())["windows"]}
    drop = {i for i, v in verdicts.items() if v["different"]}
    ret_path = HERE / "retired.json"
    retired = json.loads(ret_path.read_text()) if ret_path.is_file() else {"retired": []}
    have = {r["id"] for r in retired["retired"]}
    index = json.loads(REG.read_text(encoding="utf-8"))
    removed = []
    for shard_rel in index.get("shards", []):
        path = ROOT / shard_rel
        shard = json.loads(path.read_text(encoding="utf-8"))
        keep = [w for w in shard["windows"] if w["id"] not in drop]
        if len(keep) != len(shard["windows"]):
            removed += [(shard_rel, w) for w in shard["windows"] if w["id"] in drop]
            if not dry:
                shard["windows"] = keep
                path.write_text(json.dumps(shard, separators=(",", ":"), sort_keys=True) + "\n", encoding="utf-8")
    keep = [w for w in index.get("windows", []) if w["id"] not in drop]
    if len(keep) != len(index.get("windows", [])):
        removed += [("research/byte-windows.json", w) for w in index["windows"] if w["id"] in drop]
        if not dry:
            index["windows"] = keep
            REG.write_text(json.dumps(index, separators=(",", ":"), ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    for where, w in removed:
        v = verdicts[w["id"]]
        print("retire", w["id"], w["end"] - w["start"], "from", where, "ref", v["reference"], json.dumps(v["sites"], sort_keys=True))
        if w["id"] not in have:
            retired["retired"].append({"id": w["id"], "start": w["start"], "end": w["end"], "bytes": w["end"] - w["start"],
                                       "reference": v["reference"], "registry_file": where, "sites": v["sites"],
                                       "examples": v["examples"], "record": w})
    for r in retired["retired"]:
        v = verdicts.get(r["id"])
        if v is not None:
            r["sites"], r["examples"], r["reference"] = v["sites"], v["examples"], v["reference"]
    missing = drop - {w["id"] for _, w in removed} - have
    if missing:
        raise SystemExit("not in registry and not retired: " + ", ".join(sorted(missing)))
    print("removed", len(removed), "bytes", sum(w["end"] - w["start"] for _, w in removed),
          "retired total", len(retired["retired"]), "bytes", sum(r["bytes"] for r in retired["retired"]))
    if not dry:
        retired["retired"].sort(key=lambda r: r["id"])
        ret_path.write_text(json.dumps(retired, indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
