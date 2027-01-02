#!/usr/bin/env python3
"""Fetch the crates.io licence field of every candidate release in the #11387 crate version table.

Network step (crates.io only). Writes crates-io.json; check.py works offline from that file.
"""
import json, pathlib, time, urllib.request

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TABLE = ROOT / "research/work-items/RE-002-i11387-crate-version-table/table.json"
OUT = HERE / "crates-io.json"
UA = "crate-licence-audit (static analysis)"


def main():
    rows = json.loads(TABLE.read_text(), object_pairs_hook=_strict_object_pairs_264_2334)["rows"]
    want = sorted({(r["crate"], v) for r in rows for v in r["versions"]})
    have = json.loads(OUT.read_text(), object_pairs_hook=_strict_object_pairs_264_2334) if OUT.exists() else {}
    for crate, ver in want:
        key = f"{crate} {ver}"
        if key in have:
            continue
        url = f"https://crates.io/api/v1/crates/{crate}/{ver}"
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=30) as f:
                v = json.load(f, object_pairs_hook=_strict_object_pairs_264_2334)["version"]
            have[key] = {"license": v.get("license"), "checksum": v.get("checksum"), "yanked": v.get("yanked")}
        except Exception as e:  # recorded, not hidden
            have[key] = {"error": str(e)}
        print(key, have[key], flush=True)
        time.sleep(1.0)
    OUT.write_text(json.dumps(have, indent=1, sort_keys=True) + "\n")
    print("releases", len(want), "errors", sum(1 for v in have.values() if "error" in v))


if __name__ == "__main__":
    main()
