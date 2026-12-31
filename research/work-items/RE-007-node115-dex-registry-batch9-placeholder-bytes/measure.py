#!/usr/bin/env python3
"""Raw-equal bytes of identity batch 9 that sit inside relocation fields (review finding dex9-5).

measure.py            derive again and compare with result.json
measure.py --write    replace result.json
"""
import importlib.util, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

BATCH = ROOT / "research/work-items/RE-007-node115-dex-registry-identity-batch-9"
_spec = importlib.util.spec_from_file_location("census", ROOT / "research/work-items/RE-008-alt-state-decoders/census.py")
census = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(census)


def derive():
    doc = json.loads((BATCH / "census.json").read_text())
    pool = (BATCH / "bodies.bin").read_bytes()
    t = census.Target()
    keys = ("windows", "bytes", "raw_equal_bytes", "relocation_bytes", "placeholder_equal_bytes", "equal_non_relocation_bytes")
    sums = dict(all=dict.fromkeys(keys, 0), dex_registry_first_party=dict.fromkeys(keys, 0))
    for w in doc["windows"]:
        a, e = w["start"], w["end"]
        body, target = pool[w["offset"]:w["offset"] + e - a], t.read(a, e - a)
        r = byte_progress.compare(body, target, w["relocations"])
        masked = sorted({x["offset"] + i for x in w["relocations"] for i in range(4)})
        inside = sum(body[i] == target[i] for i in masked)
        assert r["raw_equal_bytes"] - inside == r["equal_non_relocation_bytes"], hex(a)
        row = dict(windows=1, bytes=e - a, raw_equal_bytes=r["raw_equal_bytes"], relocation_bytes=len(masked),
                   placeholder_equal_bytes=inside, equal_non_relocation_bytes=r["equal_non_relocation_bytes"])
        groups = ["all"]
        if w["component"] == "dex-registry" and not w.get("dependency"):
            groups.append("dex_registry_first_party")
        for g in groups:
            for k in keys:
                sums[g][k] += row[k]
    return dict(target_sha256=census.SHA, **sums)


def main():
    doc = derive()
    for k in ("all", "dex_registry_first_party"):
        print(k, doc[k])
    path = HERE / "result.json"
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        path.write_text(text)
        print("wrote result.json")
        return 0
    if json.loads(path.read_text()) != json.loads(text):
        print("FAIL: result.json differs")
        return 1
    print("PASS: result.json reproduces")
    return 0


if __name__ == "__main__":
    sys.exit(main())
