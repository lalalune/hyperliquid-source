"""Reveal the digest-pinned image only after verifying the sealed forecast."""
from collections import Counter
from pathlib import Path
import argparse
import json
import struct

from extract import HERE, PREFIX, RAY, ROWS, TARGET, dump, emit, frame, require, sha, u
from forecast import compiler, double, redacted
from evidence import scalar_methods, trace
from predict import place
from byte_progress import compare

SEAL = "56463c3d745be1e120de0ea393942dc7a420265532378f8831a025684c311808"
FROZEN = "71b455a142e69fc4149b27d5d47e2956bb63024cb51dc09e0efdce767b018cda"
PRIOR = "8372eedf3eb7776f491e8a2d3a30b0319f97dfc479b04ea7bfbe9a92ef4e80e0"


def checked(path, pin):
    blob = path.read_bytes()
    require(sha(blob) == pin, str(path))
    return blob


def reject(fn):
    try:
        fn()
    except ValueError:
        return
    raise ValueError("accepted broken evidence")


def preflight():
    seal = checked(HERE / "FROZEN.sha256", SEAL)
    for line in seal.decode().splitlines():
        pin, name = line.split("  ")
        checked(HERE / name, pin)
    plan = double()
    require(dump(plan) == checked(HERE / "forecast.json", FROZEN), "pre-reveal forecast")
    roles = {k:r["address"] for k,r in plan["evidence"]["roles"].items()}
    v = redacted(0)
    scalar_methods(v, roles)
    trace(v, roles.copy())
    reject(lambda: scalar_methods(v, {**roles, 10:roles[5]}))
    reject(lambda: scalar_methods(v, {**roles, 1:roles[20]}))
    # If the allegedly exclusive clock map or tracker table is visible
    # elsewhere, it cannot be assigned by the orphan rule.
    for k in (13, 19):
        p = roles[k]
        require(p not in v.refs, "exposed descriptor")
        v.refs[p] = [(0, 0)]
        reject(lambda: trace(v, roles.copy()))
        del v.refs[p]
    return plan, v, roles


def deny(raw, target):
    require(len(raw) != len(target) or not compare(raw, target, [])["raw_equal"], "false positive")


def controls(v, compiled, key, a, target, model, refs, roles, positions):
    shifted = compiled["shifted"]["models"][key]
    alternate = [roles[f["vtable"][0]] if f["kind"] == 2 else refs[-1] for f in shifted["fields"]]
    wrong = place(a, shifted, alternate)
    deny(wrong, target)
    twins, swaps = [], []
    for j, (f, p) in enumerate(zip(model["fields"], refs, strict=True)):
        if f["offset"] not in positions:
            continue
        eligible = [q for q in v.desc if q != p and v.desc[q] == v.desc[p]]
        for q in eligible:
            deny(place(a, model, refs[:j]+[q]+refs[j+1:]), target)
            twins.append([f["offset"], q])
        for q in sorted(set(roles.values())):
            if q != p and v.desc[q][:2] == v.desc[p][:2]:
                deny(place(a, model, refs[:j]+[q]+refs[j+1:]), target)
                swaps.append([f["offset"], q])
    raw = place(a, model, refs)
    for k in range(len(raw)):
        deny(raw[:k]+bytes([raw[k]^1])+raw[k+1:], target)
    for pos in positions:
        for k in range(pos, pos+4):
            for bit in range(8):
                deny(raw[:k]+bytes([raw[k] ^ (1 << bit)])+raw[k+1:], target)
    return dict(shifted_size=len(wrong), shifted_sha256=sha(wrong), other_descriptors=twins,
                same_layout=swaps, toggled_bytes=len(raw), residual_bit_flips=32*len(positions))


def check():
    plan, v, roles = preflight()
    previous = json.loads(checked(HERE / "previous.json", PRIOR))
    prior_report = json.loads(checked(RAY / "comparison.json",
        "f8b32a1cecfb6f6699e752ae69e907a4d2617792110629608e584367c05f170c"))
    prior_body = checked(RAY / "placed.bin",
        "5a6ae54f7bf79f1cdc2472340c1b17da77b424e0025981ea176da4335fc801fd")
    require(prior_report["target_sha256"] == TARGET and plan["target"] == TARGET, "target")
    obj = compiler()
    image = u.load_target()
    report, blob, totals = [], bytearray(), Counter()
    for row, old in zip(plan["rows"], previous, strict=True):
        key, a = row["key"], row["start"]
        n = image.fdes[a]["end"]-a
        model = obj["normal"]["models"][key]
        require(a == ROWS[key] == old["start"] and a+n == old["end"]
                and old["component"] == "abci" and old["target"] == "node115", "prior window")
        require(frame(image.frame(a)) == model["frame"], "whole unwind comparison")
        original = bytes.fromhex(model["body"])
        raw = place(a, model, row["targets"])
        target = image.body(a, n)
        require(raw.hex() == row["forecast"] and sha(raw) == row["sha256"]
                and sha(target) == old["target_body_sha256"], "sealed source or target")
        prev = old["source"]
        path = old["relocations"]
        field, index, residual = path["pointer"]
        require(path["path"] == str(RAY / "comparison.json") and (field,residual) == ("records","residual")
                and prev["path"] == str(RAY / "placed.bin") and prev["length"] == n, "prior paths")
        rec = prior_report[field][index]
        prior = prior_body[prev["offset"]:prev["offset"]+n]
        require(rec["start"] == a and sha(prior) == prev["body_sha256"], "stored prior")
        positions = {f["offset"] for f in rec[residual]}
        mask = {k for i in positions for k in range(i, i+4)}
        old_test = compare(prior, target, rec[residual])
        require(old_test == rec["measure"] and old_test["relocation_qualified"] and
                all(prior[k] == (original[k] if k in mask else raw[k]) for k in range(n)),
                "prior exact outside residual fields")
        result = compare(raw, target, [])
        require(result["raw_equal"] and result["relocation_bytes"] == 0, "unmasked comparison")
        fields = []
        for f, p, previous_field in zip(model["fields"], row["targets"], rec["fields"], strict=True):
            i = f["offset"]
            actual = a+i+4+struct.unpack_from("<i", target, i)[0]
            require(p == actual and previous_field["observed"] == actual and previous_field["offset"] == i,
                    "operand value")
            fields.append(dict(offset=i, kind=f["kind"], tag=f.get("vtable", [None])[0],
                               predicted=p, observed=actual, residual_before=i in positions,
                               earlier_prediction=previous_field["predicted"],
                               earlier_equal=previous_field["equal"]))
        require(sum(f["residual_before"] for f in fields) == len(positions), "residual positions")
        negative = controls(v, obj, key, a, target, model, row["targets"], roles, positions)
        row_report = dict(key=key, start=a, end=a+n, frame=model["frame"], fields=fields,
                          earlier=old_test, measure=result, offset=len(blob), controls=negative,
                          compiler_sha256=sha(original), placed_sha256=sha(raw), actual_sha256=sha(target))
        blob.extend(raw)
        report.append(row_report)
        totals.update(dict(windows=1, bytes=n, prior_raw=old_test["raw_equal_bytes"],
                           placed_raw=result["raw_equal_bytes"], mask_bytes=result["relocation_bytes"],
                           restored=len(positions), tables=len(fields)-1, helpers=1,
                           earlier_misses=sum(not f["earlier_equal"] for f in fields),
                           shifted=1, twins=len(negative["other_descriptors"]),
                           shape_swaps=len(negative["same_layout"]), toggled_bytes=n,
                           bit_flips=negative["residual_bit_flips"]))
        print(f"{a:#x} {key:9} {n}B {old_test['raw_equal_bytes']} -> {n}, "
              f"{len(positions)} restored, 0 masked, unwind PASS, shifted layout rejected")
    require((totals["prior_raw"], totals["restored"], totals["bytes"], totals["mask_bytes"]) ==
            (1146, 15, 1206, 0), "denominator")
    print("PASS", dict(totals))
    return previous, dict(target_sha256=TARGET, prior_sha256=PRIOR, forecast_sha256=FROZEN,
                          records=report, totals=dict(totals)), bytes(blob)


def propose(previous, report):
    rows = []
    for old, rec in zip(previous, report["records"], strict=True):
        new = dict(old, prior_candidate=old, evidence=str(PREFIX / "comparison.json"),
                   source=dict(encoding="binary", path=str(PREFIX / "placed.bin"),
                               offset=rec["offset"], length=rec["end"]-rec["start"],
                               body_sha256=rec["placed_sha256"]),
                   source_kind="Independent Rust 1.95.0 checkpoint visitor with placed PC32 and PLT32",
                   boundary_basis="Full STT_FUNC and matching #115 FDE. Ten residual visitor bodies "
                                  "withheld for shared descriptor inference from disjoint visitors, "
                                  "readers, writers and launcher roles. No masks.")
        del new["relocations"]
        rows.append(new)
    names = ["placed.bin", "comparison.json", "forecast.json", "previous.json", "compiler.json",
             "FROZEN.sha256"]
    return dict(windows=rows, data_windows=[],
                evidence_sha256={str(PREFIX / n):sha((HERE / n).read_bytes()) for n in names})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--save", action="store_true")
    parser.add_argument("--propose", type=Path)
    args = parser.parse_args()
    previous, report, raw = check()
    emit("comparison.json", dump(report), args.save)
    emit("placed.bin", raw, args.save)
    if args.propose:
        args.propose.write_bytes(dump(propose(previous, report)))
