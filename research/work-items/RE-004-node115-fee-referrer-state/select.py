#!/usr/bin/env python3
"""RE-004 (#3913): referral-state serializers compared with node #115.

select.py --write DIR_A DIR_B DIR_C  pick bodies from the post-ThinLTO objects of harness/a, b and c (target/release/deps),
                                check every operand with census.operand_check, write bodies.bin and census.json
select.py [--rebuild DIR_A DIR_B DIR_C]  replay census.json (extents, digests, a flipped byte per window); with object dirs
                                also require that the fresh objects reproduce every body with equal operands
select.py --register            add the windows to the sharded registry (prefix in plan.json)
No target execution.
"""
import glob
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location("census", ROOT / "research/work-items/RE-008-alt-state-decoders/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE = HERE
import byte_progress  # noqa: E402  (path set up by census)

Q = "referral quantity (ten decimals, trailing zeros cut, -0 written 0) serialized as a string"
STATS = "referral token stats {cumVlm, cumRewardedFeesSinceReferred, cumFeesRewardedToReferrer}"
STATE = "ReferrerState adjacently tagged {stage, data}: needToTrade {required}, needToCreateCode, ready {code, nReferrals, referralStates}"
# (harness, start, size, label)
UNITS = [
    ("a", 0x24A5A00, 163, Q + ", rmp-serde &mut Vec<u8> writer (callers 0x273a730 and 0x25ddab0)"),
    ("b", 0x24A5AB0, 163, Q + ", rmp-serde owned Vec<u8> struct-map writer (caller 0x2739fc0)"),
    ("a", 0x2739C90, 806, "referral state entry {cumVlm, cumRewardedFeesSinceReferred, cumFeesRewardedToReferrer, timeJoined, user, tokenToState} rmp-serde Serialize, &mut Vec<u8> writer"),
    ("c", 0x2739840, 1093, "referral state entry {cumVlm, cumRewardedFeesSinceReferred, cumFeesRewardedToReferrer, timeJoined, user, tokenToState} rmp-serde Serialize, owned Vec<u8> struct-map writer"),
    ("b", 0x2739FC0, 1900, STATE + " rmp-serde Serialize, owned Vec<u8> struct-map writer"),
    ("b", 0x273A730, 1091, STATE + " rmp-serde Serialize, &mut Vec<u8> writer"),
]


def objs(d):
    return [census.Obj(Path(p)) for p in sorted(glob.glob(f"{d}/fees_referrer.fees_referrer.*.rcgu.o"))]


def matches(t, objects, start, size):
    target = t.read(start, size)
    for obj in objects:
        for fn in obj.funcs:
            if len(fn[1]) != size:
                continue
            r = byte_progress.compare(fn[1], target, census.rows_for(fn))
            if r["relocation_qualified"]:
                counts, bad, _ = census.operand_check(t, obj, fn, start)
                if not bad:
                    yield obj, fn, r, counts


def write(dirs):
    t = census.Target()
    built = {k: objs(v) for k, v in dirs.items()}
    pool, windows, seen = bytearray(), [], {}
    for h, start, size, label in UNITS:
        assert t.fde.get(start) == start + size, hex(start)
        found = list(matches(t, built[h], start, size))
        assert found, hex(start)
        obj, fn, r, counts = found[0]
        body = fn[1]
        if body not in seen:
            seen[body] = len(pool)
            pool += body
        target = t.read(start, size)
        print(hex(start), size, "B harness", h, fn[0][:60], "raw-equal", r["raw_equal_bytes"], "operands", dict(sorted(counts.items())))
        windows.append({"start": start, "end": start + size, "component": "fees", "dependency": None, "harness": h,
                        "symbol": label, "build_symbol": fn[0], "offset": seen[body],
                        "body_sha256": hashlib.sha256(body).hexdigest(),
                        "target_body_sha256": hashlib.sha256(target).hexdigest(),
                        "raw_equal_bytes": r["raw_equal_bytes"], "operands": dict(sorted(counts.items())),
                        "relocations": [{k: v for k, v in x.items() if k != "symbol"} for x in census.rows_for(fn)]})
    windows.sort(key=lambda w: w["start"])
    (HERE / "bodies.bin").write_bytes(pool)
    doc = {"target_sha256": census.SHA, "crate": "fees_referrer", "windows_total": len(windows),
           "bytes_total": sum(w["end"] - w["start"] for w in windows),
           "raw_equal_bytes": sum(w["raw_equal_bytes"] for w in windows), "unique_bodies": len(seen),
           "not_selected": {}, "windows": windows}
    (HERE / "census.json").write_text(json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n")


def rebuild(dirs):
    t = census.Target()
    built = {k: objs(v) for k, v in dirs.items()}
    doc = json.loads((HERE / "census.json").read_text())
    for w in doc["windows"]:
        ok = any(hashlib.sha256(fn[1]).hexdigest() == w["body_sha256"]
                 for _, fn, _, _ in matches(t, built[w["harness"]], w["start"], w["end"] - w["start"]))
        assert ok, "rebuild does not reproduce " + hex(w["start"])
    print("fresh objects reproduce", len(doc["windows"]), "windows")


def alone(d):
    t = census.Target()
    objects = objs(d)
    extra = [(0x273B550, 571), (0x273B790, 884)]
    hit = [hex(start) for _, start, size, _ in UNITS if list(matches(t, objects, start, size))]
    more = [hex(start) for start, size in extra if list(matches(t, objects, start, size))]
    print("one build reproduces", len(hit), "of", len(UNITS), "windows:", " ".join(hit), "; stats writers registered by i3921:", " ".join(more))


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["--alone"]:
        alone(a[1])
        sys.exit(0)
    if a[:1] == ["--write"]:
        write({"a": a[1], "b": a[2], "c": a[3]})
    if a[:1] == ["--register"]:
        census.register()
    d = census.verify(None)
    print("verified", d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal")
    if a[:1] in (["--rebuild"], ["--write"]):
        rebuild({"a": a[1], "b": a[2], "c": a[3]})
