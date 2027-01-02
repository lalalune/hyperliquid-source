"""Recheck whole hub links and their negative controls without running any ELF."""
import argparse
import gzip
import json
import sys
from collections import Counter
from copy import deepcopy
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
WORK = ROOT / "research/work-items"
HUB = WORK / "RE-009-i3910-hub-reference"
AUDIT = WORK / "RE-009-i3910-storage-integration/baseline/records.json"
REFERENCE = WORK / "RE-009-i3910-storage-reference-check"
sys.path.insert(0, str(HUB))
import replay as old
import helper_frames
from replay import refs, verify, require, sha

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PINS = {
    ROOT / "tools/unwind_compare_115.py": "3a15a9ddb3065cd96e8b01392ad2c00b6390b2575d788ecac8a098e21c4d06ba",
    WORK / "RE-009-i3910-marker-reference/linked.py": "fcc044a135c4bb1b0d72771da467692d37beac9231ee24d89bd8539199885808",
    HUB / "comparison.json": "281fe9b47e025a43301abd3a75b7a1b55d97e54e8f9073727d6744ccdb65079a",
    HUB / "records.json": "4e0bec097928e0cb148c7383a432be168e637c33f23644070c5384ba52b892e9",
    HUB / "replay.py": "e75ed2d4bf1bd3d343c2777b683837f0d2e4870eae30176c6da37e63c8ca6c5d",
    HUB / "capture.py": "3f0346723db104118b2a79404fa8a38e037ca1d708270a4942ba32080e5a1a52",
    HUB / "project.py": "a614e723c12f3367c1f80cbbae009532ca981ca4c0d482d57174965c038eedeb",
    HUB / "wrapper.sh": "b90b8c81e6445d683b659b14d26006b37601c1a2933ae4fa0b21d4d009a72336",
    REFERENCE / "refs.py": "2d7c70993f0045805ba31866d258618438f5004a213172433ae9e03b2006d1c1",
    REFERENCE / "verify.py": "3f7bc06d241b05aacefb0b24b4294b2104e4fd35ac65ee9cb5c02f152129401a",
    AUDIT: "90a4b20ea87220510c25e02d5b68985dbca5bd79a864c5224c66967359447342",
}
# Each positive record must be one complete caller from one link.
CASES = {
    "evm-hub": ("baseline", "retalign", "lmemlxipsccp", "lmemlinline275", "lmem", "lmemsortpair", "lmemsortpairzip"),
    "core-hub": ("baseline", "siblingcopycgu8", "siblingcgu16", "siblingcgu16dmod"),
}
EXPECT = {"evm-hub": {107: "data", 282: "code", 1011: "code"}, "core-hub": {302: "code", 898: "code"}}


def pretty(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode()


def read(folder):
    result = {}
    for name, cases in CASES.items():
        for case in cases:
            key = f"{case}-{name}"
            item, = json.loads((folder / (key + ".json")).read_bytes())
            if case == cases[-1]:
                item["helper_frames"] = json.loads((folder / f"frames-{name}.json").read_bytes())
            result[key] = item
    return result


def controls(node, negative, positive, idx):
    """The prior classification must survive a fresh link and every false promotion fails."""
    prior, orig = negative
    chosen, obj = positive
    false = deepcopy(prior)
    false["fields"][idx]["class"] = chosen["fields"][idx]["class"]
    old.refuse(lambda: old.inspect(node, false, orig, False))
    # A caller without the new helper's bytes cannot reuse its classification.
    mixed = deepcopy(obj)
    mixed["fields"][idx] = orig["fields"][idx]
    old.refuse(lambda: old.inspect(node, chosen, mixed, False))
    field = chosen["fields"][idx]
    edge = obj["fields"][idx]
    tested = 0
    if "writer" in edge:
        functions = [c for item in edge["writer"] for c in item.get("reserve", [])]
        require(len(functions) == 2, "expected two reserve calls")
        for item in functions:
            body = bytes.fromhex(item["linked"])
            wrong = bytes([body[0] ^ 1]) + body[1:]
            old.refuse(lambda: old.code_check(item["compiled"], wrong.hex()))
            tested += 1
    else:
        wrong = deepcopy(edge)
        code = bytes.fromhex(wrong["callee"])
        require(0 not in field["compiled"]["fields"], "first instruction is masked")
        wrong["callee"] = (bytes([code[0] ^ 1]) + code[1:]).hex()
        old.refuse(lambda: old.child(node, field, wrong))
        tested += 1
    return tested


def validate(node, data):
    prior = {v["start"]: v for v in json.loads((HUB / "records.json").read_bytes())}
    history = json.loads(AUDIT.read_bytes())
    out, changes, profile, remaining = [], [], {}, []
    totals = Counter()
    require(set(data) == {f"{c}-{n}" for n, cases in CASES.items() for c in cases},
            "capture set")
    for name, cases in CASES.items():
        start, = old.PCS[name]
        prior_row = prior[hex(start)]
        baseline = None
        for case in cases:
            key = f"{case}-{name}"
            capture = data[key]
            row, = capture["rows"]
            obj, = capture["definitions"]
            active = bool(EXPECT[name]) and case == cases[-1]
            require(capture["build"] == name and row["start"] == hex(start), "scope")
            require(all(row[k] == prior_row[k] for k in ("bytes", "sha256", "start")),
                    "different caller")
            require(len(row["fields"]) == len(prior_row["fields"]), "field count")
            if case == "lmemlinline275":
                # The generic checker accepts a matching four-entry table when the
                # methods' own capacity helpers differ. The existing hub replay refuses it.
                verify.check(node, row)
                old.refuse(lambda: old.inspect(node, row, obj, False))
                field, = [f for f in row["fields"] if f["offset"] == 107]
                edge, = [f for f in obj["fields"] if f["offset"] == 107]
                require(field["class"] == "data", "expected generic promotion")
                old.refuse(lambda: old.methods(node, field, edge))
                # Ask only for diagnostics under the failed verdict. The archived
                # caller stays untouched and is always excluded from the selection.
                writer = old.methods(node, {**field, "class": "other"}, edge)
                require([w["compiled_size"] for w in writer if "reserve" in w] ==
                        [298, 298], "unexpected rejected writer")
                profile[key] = dict(start=hex(start), rejected="reserve mismatch", writer=writer)
                totals["rejected_writer_links"] += 1
                print(key, "rejected after both writer methods reach 298-byte reserves")
                continue
            profile[key] = old.inspect(node, row, obj, active)
            if case == "retalign":
                fold, = [f for f in profile[key]["helpers"] if f["offset"] == 282]
                require(fold["compiled_size"] == fold["target_size"] == 335 and
                        len(fold["different_bytes_outside_fields"]) == 77,
                        "same-length fold control")
                totals["rejected_same_size_folds"] += 1
            if case == "lmemsortpair":
                drift, = [f for f in profile[key]["helpers"] if f["offset"] == 1011]
                require(drift["compiled_size"] == 302 and drift["target_size"] == 298,
                        "expected different vector release")
                require(all(f["class"] in refs.SAME + ("cell",)
                            for f in row["fields"] if f["offset"] != 1011),
                        "unexpected additional difference")
                totals["rejected_sort_contexts"] += 1
            if case == "lmemsortpairzip":
                earlier, = data["lmemsortpair-evm-hub"]["rows"]
                changes_from_map_copy = [a["offset"] for a, b in zip(
                    earlier["fields"], row["fields"]) if a != b]
                require(changes_from_map_copy == [1011], "another map-copy field changed")
            if case == "siblingcopycgu8":
                collector, = [f for f in profile[key]["helpers"] if f["offset"] == 302]
                require(collector["compiled_size"] == 547 and collector["target_size"] == 370,
                        "wrong collector control")
                totals["rejected_collector_contexts"] += 1
            if case == "lmemlxipsccp":
                leaf, = [f for f in row["fields"] if f["offset"] == 468]
                require(leaf["class"] == "other" and leaf["compiled"]["size"] == 1726 and
                        leaf["to"] == "0x3577e30", "expected leaf regression")
                require(all(w.get("masked_reserve_equal", True) for w in profile[key]["writer"]),
                        "expected reserve matches")
                totals["rejected_leaf_regressions"] += 1
            print(key, verify.summary([row]))
            if case == "baseline":
                require(row == prior_row, "prior complete row did not reproduce")
                baseline = (row, obj)
            actual = {}
            for i, (a, b) in enumerate(zip(prior_row["fields"], row["fields"])):
                require(all(a[k] == b[k] for k in ("kind", "offset", "to", "delta")),
                        "caller field identity")
                if a["class"] != b["class"]:
                    actual[a["offset"]] = b["class"]
                if not active:
                    continue
                if a["class"] in refs.SAME + ("cell",):
                    require(a == b, "prior field changed")
                if b["class"] not in refs.SAME:
                    remaining.append([hex(start), b["offset"], b["to"], b["class"]])
                if a["class"] != b["class"]:
                    require(a["class"] == "other" and b["class"] in refs.SAME,
                            "unexpected improvement")
                    changes.append([hex(start), b["offset"], b["to"], a["class"], b["class"]])
                    totals["rejected_helper_changes"] += controls(node, baseline, (row, obj), i)
                    totals["rejected_false_promotions"] += 1
                    totals["rejected_mixed_captures"] += 1
            if active:
                require(actual == EXPECT[name], "unexpected changed sites")
                require(profile[key]["frame"] == "equal", "different caller unwind in #115")
                frames = helper_frames.verify(node, capture, capture["helper_frames"])
                profile[key]["helper_frames"] = frames
                print("Helper unwind", [(f["helper"], f["unwind"]) for f in frames])
                for which in capture["helper_frames"]:
                    wrong = deepcopy(capture["helper_frames"])
                    wrong[which]["compiler"]["range"] += 1
                    old.refuse(lambda: helper_frames.verify(node, capture, wrong))
                    totals["rejected_helper_frames"] += 1
                    # A paired edit must still disagree with the real FDE.
                    wrong = deepcopy(capture["helper_frames"])
                    for part in ("compiler", "linked_frame"):
                        row_frame = wrong[which][part]
                        row_frame["cfa"] += "00"
                    old.refuse(lambda: helper_frames.verify(node, capture, wrong))
                    totals["rejected_paired_frames"] += 1
                out.append(row)
                totals["rejected_operand_changes"] += len(row["fields"])
                totals["rejected_row_changes"] += 3 * len(row["fields"])
    merged = {v["start"]: v for v in out}
    require(merged and len(merged) == len(out), "expected unique complete improvements")
    for label, new in (("prior", prior), ("with changes", {**prior, **merged})):
        audit = [new.get(r["start"], r) for r in history]
        require(len(audit) == 97 and verify.controls(node, audit) == 11, "audit controls")
        for record in audit:
            verify.check(node, record)
        print("Frozen audit", label, verify.summary(audit))
        totals["rejected_audit_changes"] += 11
    print("Controls", dict(totals))
    print("Improvements", changes)
    print("Remaining in selected rows", remaining)
    return out, dict(target_sha256=TARGET, results=profile, improvements=changes,
                     remaining=remaining, controls=dict(totals),
                     inputs={str(p.relative_to(ROOT)): h for p, h in PINS.items()})


def run(fresh, write):
    for path, digest in PINS.items():
        require(sha(path.read_bytes()) == digest, str(path))
    prior = json.loads((HUB / "comparison.json").read_bytes())
    require(old.path_ids() == prior["pinned_inputs"], "changed hub probe or comparison inputs")
    node = refs.Target()
    require(sha(node.elf.data) == TARGET, "unexpected ELF")
    archive = HERE / "captures.json.gz"
    if write:
        require(fresh is not None, "--write requires --fresh")
        data = read(fresh)
    else:
        data = json.loads(gzip.decompress(archive.read_bytes()))
        log = (HERE / "build.log").read_text().splitlines()
        for tag, capture in data.items():
            group = {k: val for k, val in capture.items() if k != "helper_frames"}
            require(log.count(f"{sha(pretty([group]))} {tag}.json") == 1, "changed link " + tag)
        print("Validated", len(data), "independent link captures against the build log")
    rows, result = validate(node, data)
    if write:
        archive.write_bytes(gzip.compress(old.as_json(data), compresslevel=9, mtime=0))
    if fresh and not write:
        now = read(fresh)
        fresh_rows, report = validate(node, now)
        require(rows == fresh_rows, "changed complete caller records")
        for key in data:
            require(now[key]["rows"] == data[key]["rows"], "changed evidence")
            a, = data[key]["definitions"]
            b, = now[key]["definitions"]
            require(all(a[k] == b[k] for k in ("object", "frame", "node_frame", "start")),
                    "changed compiler object or unwind")
            if "helper_frames" in data[key]:
                for which, helper in data[key]["helper_frames"].items():
                    other = now[key]["helper_frames"][which]
                    require(all(helper[k] == other[k] for k in
                                ("start", "object", "compiler", "linked_frame")), "changed helper")
            # Link order and paths can change addresses, linked bytes and raw equality counts.
            for kind in ("start", "unlinked", "bindings", "helpers", "writer"):
                require(report["results"][key].get(kind) == result["results"][key].get(kind),
                        "changed " + kind)
        print("Fresh compiler bytes, unwind, helper comparisons and records agree")
    for name, obj in (("records.json", rows), ("comparison.json", result)):
        path = HERE / name
        blob = pretty(obj)
        if write:
            path.write_bytes(blob)
        else:
            require(log.count(f"{sha(blob)} {name}") == 1, "changed archived " + name)
        require(path.read_bytes() == blob, "changed " + name)
        print(sha(blob), name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--fresh", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    run(args.fresh, args.write)
