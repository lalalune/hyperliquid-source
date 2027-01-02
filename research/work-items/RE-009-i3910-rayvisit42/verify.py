"""Reveal after both forecasts, keep all misses, propose exact windows only."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct

from capture import HERE, PREFIX, TARGET, VIS, dump, frame, require, scope, sha, u
from predict import choice, double, place
from view import Outside
from partials import arities, controlled, publish

FREEZE = "dbb23559ec74f151c10e42d73321e957c51880c7d60344eb259d274e669facb1"
BASE = "6c8e49ef0dc774a5656a14251c907e4bd627f446"
OLD = "159a4d0979aa7ae9246bb80adf42cdab206c382f36948a58dee64e1395114e27"


def equal(target, candidate):
    require(target == candidate, "raw code mismatch")


def reject(fn):
    try:
        fn()
    except ValueError:
        return
    raise ValueError("corruption accepted")


def controls(v, plan):
    for a in v.roots:
        reject(lambda: v.code(a))
    # Remove a required method, a drop association and a disjoint helper
    # witness before solving. No target bytes are involved in these changes.
    a = 0x43071c0
    selected = choice(v, a)[0]
    descriptor = v.desc.pop(selected[2])
    reject(lambda: choice(v, a))
    v.desc[selected[2]] = descriptor
    a = 0x443d130
    for parent in v.parents[a]:
        before = v.desc[parent]
        v.desc[parent] = before[:2] + (None,) + before[3:]
    reject(lambda: choice(v, a))
    which = v.group(a)[1]
    slot = int(which["exterior_edge"], 16)
    v.calls[slot] = [(k, j) for k, j in v.calls[slot] if k != int(which["seed"], 16)]
    reject(lambda: v.group(a))
    require(len(set(x["start"] for x in plan["rows"])) == len(v.roots), "duplicate forecast")
    return dict(denied=len(v.roots), missing_descriptor=True, missing_drop=True, missing_helper=True)


def reveal(plan, previous, v, anchors):
    sections = json.loads((HERE / "sections.json").read_bytes())["models"]
    old = (VIS / "bodies.bin").read_bytes()
    historical = json.loads((VIS / "records.json").read_bytes())["models"]
    image = u.load_target()
    report, blob = [], bytearray()
    total = Counter()
    roots = scope()
    require(len(previous) == len(plan["rows"]) == 41, "forecast size")
    for r, prior in zip(plan["rows"], previous, strict=True):
        a = r["start"]
        n, key, role = roots[a]
        require(a == prior["start"] and a+n == prior["end"] == image.fdes[a]["end"]
                and key == r["model"] and prior["component"] == "abci" and prior["target"] == "node115",
                "predecessor FDE or ownership")
        src = prior["source"]
        require(src["encoding"] == "binary" and src["path"] == str(VIS / "bodies.bin")
                and src["length"] == n and prior["relocations"]["pointer"] == ["models", key, "fields"],
                "prior provenance")
        model = sections[str(key)]
        obj = bytes.fromhex(model["body"])
        require(obj == old[src["offset"]:src["offset"]+n] and sha(obj) == src["body_sha256"]
                and historical[key]["fields"] == model["fields"], "compiler differs from original object")
        raw = place(a, model, r["targets"])
        require(raw.hex() == r["forecast"] and frame(image.frame(a)) == model["frame"],
                "placement or call-frame drift")
        target = image.body(a, n)
        ranges = [(f["offset"], 4) for f in model["fields"]]
        require(sha(target) == prior["target_body_sha256"] and u.same_code(obj, ranges, target),
                "prior target or nonfield byte")
        fields = []
        for f, value in zip(model["fields"], r["targets"], strict=True):
            pos = f["offset"]
            got = a+pos-f["addend"]+struct.unpack_from("<i", target, pos)[0]
            typ = "table" if f["kind"] == 2 else "group"
            require((got == value) == (target[pos:pos+4] == raw[pos:pos+4]), "rel32 comparison")
            fields.append(dict(offset=pos, kind=typ, predicted=value, observed=got, equal=got == value))
            total[typ] += 1
            total[typ+"_equal"] += int(got == value)
        equal_fields = sum(t["equal"] for t in fields)
        ok = target == raw
        require(ok == (equal_fields == len(fields)), "full-body comparison")
        row = dict(start=a, end=a+n, frame=model["frame"], compiler_sha256=sha(obj),
                   target_sha256=sha(target), predicted_sha256=sha(raw), byte_exact=ok,
                   raw_equal_bytes=sum(x == y for x, y in zip(raw, target, strict=True)),
                   compiler_equal_bytes=sum(x == y for x, y in zip(obj, target, strict=True)),
                   evidence=r["basis"]["rule"], fields=fields, tier=role)
        total["frames"] += 1
        total["bytes"] += n
        total["compiler_equal"] += row["compiler_equal_bytes"]
        total["predicted_equal"] += row["raw_equal_bytes"]
        published, details = publish(v, anchors, r, ok, target)
        row.update(details, placed_offset=len(blob), placed_sha256=sha(published))
        blob += published
        total["accepted_fields"] += details["accepted"]
        total["published_equal"] += details["measure"]["raw_equal_bytes"]
        total["residual_fields"] += len(details["residual"])
        if ok:
            equal(target, raw)
            total["exact"] += 1
            total["exact_bytes"] += n
            total["exact_fields"] += len(fields)
            for i in range(n):
                reject(lambda: equal(target, raw[:i]+bytes([raw[i]^1])+raw[i+1:]))
                total["byte_controls"] += 1
            for pos, width in ranges:
                for j in range(pos, pos+width):
                    for bit in range(8):
                        reject(lambda: equal(target, raw[:j]+bytes([raw[j]^(1 << bit)])+raw[j+1:]))
                        total["field_bit_controls"] += 1
        else:
            reject(lambda: equal(target, raw))
        print(f"{a:#x} {n:3}B {equal_fields}/{len(fields)} "
              f"compiler={row['compiler_equal_bytes']} forecast={row['raw_equal_bytes']} "
              + ("EXACT" if ok else "MISS " + " ".join(
                  f"+{f['offset']:x} {f['predicted']:#x}->{f['observed']:#x}" for f in fields if not f["equal"])))
        report.append(row)
    require(total["frames"] == 41 and total["bytes"] == 7672 and total["group"] == 41
            and total["table"] == 139, "cohort denominator")
    return dict(target_sha256=TARGET, baseline=BASE, previous_sha256=OLD,
                forecast_sha256=FREEZE, totals=dict(total), records=report), bytes(blob)


def propose(report, previous):
    windows = []
    for j, (r, prior) in enumerate(zip(report["records"], previous, strict=True)):
        entry = dict(prior, prior_candidate=prior,
                     source=dict(encoding="binary", path=str(PREFIX / "placed.bin"),
                                 offset=r["placed_offset"], length=r["end"]-r["start"],
                                 body_sha256=r["placed_sha256"]),
                     source_kind="Independent Rust 1.95.0 checkpoint field visitor with placed PC32 and PLT32",
                     boundary_basis="Full STT_FUNC and matching #115 FDE. Compiler fields predicted "
                                    "with all 41 visitor bodies absent. Supporting inference: " + r["evidence"] + ".",
                     evidence=str(PREFIX / "comparison.json"))
        if r["residual"]:
            entry["relocations"] = dict(path=str(PREFIX / "comparison.json"),
                                        pointer=["records", j, "residual"])
            entry["source_kind"] = "Independent Rust 1.95.0 checkpoint visitor with partial operand placement"
            entry["boundary_basis"] += " Unresolved descriptors remain compiler PC32 fields."
        else:
            del entry["relocations"]
        windows.append(entry)
    names = ["placed.bin", "forecast.json", "comparison.json", "previous.json", "sections.json", "scope.json"]
    return dict(windows=windows, data_windows=[],
                evidence_sha256={str(PREFIX / name): sha((HERE / name).read_bytes()) for name in names})


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--save", action="store_true")
    parser.add_argument("--propose", type=Path)
    options = parser.parse_args()
    plan = double()
    require(sha(dump(plan)) == FREEZE and dump(plan) == (HERE / "forecast.json").read_bytes(),
            "frozen double forecast")
    neg = controls(Outside(0), plan)
    print("frozen", FREEZE, "denied", neg["denied"], "structural negatives", len(neg)-1)
    raw = (HERE / "previous.json").read_bytes()
    require(sha(raw) == OLD, "previous snapshot")
    prior = json.loads(raw)
    v = Outside(0)
    anchors = controlled(v)
    require(anchors == controlled(Outside(0xcc)), "partial controls depend on fill")
    result, blob = reveal(plan, prior, v, anchors)
    first = json.loads((HERE / "first.json").read_bytes())
    require(first["controls"] == neg and first["forecast_sha256"] == FREEZE, "first controls")
    require(all(result["totals"][k] == val for k, val in first["totals"].items()), "first scoring")
    index = 0
    for x, y in zip(first["records"], result["records"], strict=True):
        require(all(y[k] == val for k, val in x.items() if k != "placed_offset"), "first evidence")
        if x["byte_exact"]:
            require(index == x["placed_offset"], "first offset")
            index += x["end"] - x["start"]
    result["partial_anchors"] = anchors
    result["helper_calibration"] = arities(v)
    print("helper control", json.dumps(result["helper_calibration"], sort_keys=True))
    neg.update(removed_anchors=9, placed_operand_changes=result["totals"]["accepted_fields"])
    require(result["totals"]["accepted_fields"] == 154 and result["totals"]["residual_fields"] == 26,
            "residual masks")
    result["controls"] = neg
    for name, data in (("placed.bin", blob), ("comparison.json", dump(result))):
        path = HERE / name
        if options.save:
            path.write_bytes(data)
        require(path.read_bytes() == data, "evidence drift " + name)
    print(json.dumps(result["totals"], sort_keys=True))
    print("PASS", TARGET, "placed.bin", sha(blob))
    if options.propose:
        with options.propose.open("xb") as out:
            out.write((json.dumps(propose(result, prior), indent=2)+"\n").encode())


if __name__ == "__main__":
    main()
