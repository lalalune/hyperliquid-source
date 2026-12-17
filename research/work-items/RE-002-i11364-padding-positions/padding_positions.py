#!/usr/bin/env python3
"""RE-002 #11364: classify padding-only unwind differences by object position.

--report   regenerate results.tsv and summary.json from the authenticated node.
--check    verify those files, every record transformation, and the sysroot rule.
--rebuild  rebuild two small representative harnesses and write rebuilds.json.

The captured node is parsed, never executed. Rebuilds compile Rust objects but do not link or run them.
"""
import argparse
import csv
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = ROOT / "research/work-items/RE-002-node115-unwind-comparison"
WORK = ROOT / "work/i11364-padding-positions"
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(SOURCE))
import unwind_compare_115 as unwind  # noqa: E402
import compare  # noqa: E402

FIELDS = ("start", "direction", "node_fde_va", "candidate_record", "harness", "symbol", "node_cfa_bytes")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def classify(target):
    rows = []
    for row in csv.DictReader((SOURCE / "results.tsv").open(), delimiter="\t"):
        if row["result"] != "padding":
            continue
        start = int(row["start"], 16)
        frame = target.frame(start)
        node_padded = unwind.trimmed(frame["cfa"]) != frame["cfa"]
        candidate = dict(frame)
        candidate["cfa"] = unwind.trimmed(frame["cfa"]) if node_padded else frame["cfa"] + bytes(4)
        require(compare.digest(candidate) == row["record"], f'{row["start"]}: candidate record hash')
        require(unwind.differences(candidate, frame) == ["cfa"], f'{row["start"]}: not only CFA padding')
        require(unwind.trimmed(candidate["cfa"]) == unwind.trimmed(frame["cfa"]),
                f'{row["start"]}: unpadded CFA program')
        rows.append({
            "start": row["start"],
            "direction": "node-padded" if node_padded else "rebuild-padded",
            "node_fde_va": f'{frame["fde"]:x}',
            "candidate_record": row["record"],
            "harness": row["harness"],
            "symbol": row["symbol"],
            "node_cfa_bytes": str(len(frame["cfa"])),
        })
    return rows


def rebuild_data():
    path = HERE / "rebuilds.json"
    return json.loads(path.read_text()) if path.exists() else {"rows": [], "missing": [], "builds": []}


def summary(rows):
    rebuilt = rebuild_data()
    directions = Counter(row["direction"] for row in rows)
    return {
        "target_sha256": unwind.SHA256,
        "basis_commit": "467c448364caed6c41c5477f76e71466a83b009b",
        "source_results_sha256": hashlib.sha256((SOURCE / "results.tsv").read_bytes()).hexdigest(),
        "padding_rows": len(rows),
        "directions": dict(sorted(directions.items())),
        "marked_side_is_final_fde": True,
        "unmarked_side_may_also_be_final_fde": True,
        "final_unmarked_counterexample": "5cf0700",
        "sysroot_padding_rule": compare.padding_rule(),
        "direct_rebuild": {
            "reproduced_rows": len(rebuilt["rows"]),
            "node_padded": sum(row["direction"] == "node-padded" for row in rebuilt["rows"]),
            "rebuild_padded": sum(row["direction"] == "rebuild-padded" for row in rebuilt["rows"]),
            "missing": rebuilt["missing"],
        },
    }


def report(target):
    rows = classify(target)
    with (HERE / "results.tsv").open("w") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS, delimiter="\t", lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    out = summary(rows)
    (HERE / "summary.json").write_text(json.dumps(out, indent=2) + "\n")
    return out


def check_rebuilds(rows):
    by_start = {row["start"]: row for row in rows}
    data = rebuild_data()
    for row in data["rows"]:
        want = by_start[row["start"]]
        require(row["direction"] == want["direction"], f'{row["start"]}: rebuild direction')
        require(row["rebuild_marked"] == (row["direction"] == "rebuild-padded"),
                f'{row["start"]}: rebuild marker')
        require(row["rebuild_fde_section_offset"] % 8 == row["rebuild_fde_offset_mod8"],
                f'{row["start"]}: rebuild offset')
        require(row["node_cfa_bytes"] == int(want["node_cfa_bytes"]), f'{row["start"]}: node CFA size')
        require(row["node_fde_va"] == int(want["node_fde_va"], 16), f'{row["start"]}: node FDE VA')
        require(row["last_fde"] == (row["fde_position"] == row["object_fdes"]),
                f'{row["start"]}: object position')
    counter = next(row for row in data["rows"] if row["start"] == "5cf0700")
    require(counter["last_fde"] and not counter["rebuild_marked"], "final unmarked counterexample")
    require((counter["rebuild_fde_section_offset"] + 16 + counter["rebuild_cfa_bytes"]) % 8 == 0,
            "counterexample unpadded end alignment")
    return data


def check(target):
    rows = classify(target)
    with (HERE / "results.tsv").open() as stream:
        saved = list(csv.DictReader(stream, delimiter="\t"))
    require(rows == saved, "results.tsv drift")
    require(summary(rows) == json.loads((HERE / "summary.json").read_text()), "summary.json drift")
    rebuilt = check_rebuilds(rows)
    return {"padding_rows": len(rows), "direct_rebuild_rows": len(rebuilt["rows"]),
            "directions": dict(Counter(row["direction"] for row in rows))}


def rebuild(target, rows):
    compare.WORK = WORK
    harnesses = list(csv.DictReader((SOURCE / "harnesses.tsv").open(), delimiter="\t"))
    symbols = {int(line.split("\t")[0]): line.rstrip("\n").split("\t", 1)[1]
               for line in (SOURCE / "symbols.tsv").open()}
    results, missing, builds = [], [], []

    def scan(blob, wanted, source):
        obj = unwind.Object(blob)
        places = list(obj.frame_places())
        for names, shndx, offset, size in obj.functions():
            for row in wanted:
                key = (int(row["start"], 16), symbols[int(row["symbol"])], row["candidate_record"])
                if key in {tuple(item["key"]) for item in results}:
                    continue
                start, symbol, record = key
                if names[0] != symbol:
                    continue
                frame = obj.frame(shndx, offset)
                if not frame or compare.digest(frame) != record or frame["range"] != size:
                    continue
                if not unwind.same_code(*obj.body(shndx, offset, size), target.body(start, size)):
                    continue
                place = (shndx, offset)
                marked = unwind.trimmed(frame["cfa"]) != frame["cfa"]
                require(marked == (row["direction"] == "rebuild-padded"), f'{row["start"]}: direction')
                require(unwind.cause(frame, target.frame(start)) == "padding", f'{row["start"]}: cause')
                results.append({
                    "key": key,
                    "start": row["start"],
                    "harness": int(row["harness"]),
                    "direction": row["direction"],
                    "object": source,
                    "fde_position": places.index(place) + 1,
                    "object_fdes": len(places),
                    "last_fde": place == places[-1],
                    "rebuild_marked": marked,
                    "rebuild_fde_section_offset": obj._sites[place][1],
                    "rebuild_fde_offset_mod8": obj._sites[place][1] % 8,
                    "node_fde_va": target.frame(start)["fde"],
                    "node_fde_va_mod8": target.frame(start)["fde"] % 8,
                    "rebuild_cfa_bytes": len(frame["cfa"]),
                    "node_cfa_bytes": len(target.frame(start)["cfa"]),
                })
                print(json.dumps(results[-1]), flush=True)

    for harness in (153, 40):
        wanted = [row for row in rows if int(row["harness"]) == harness]
        name = harnesses[harness]["name"]
        print("BUILD", harness, name, flush=True)
        if name.endswith(".rs"):
            output = WORK / f"probe-{harness}.o"
            output.parent.mkdir(parents=True, exist_ok=True)
            blob, note = compare.compile_file(ROOT / name, output)
            require(blob and not note, f"{name}: {note}")
            builds.append({"harness": harness, "name": name, "kind": "rustc", "note": note})
            scan(blob, wanted, str(output.relative_to(ROOT)))
        else:
            ledger = compare.Ledger(target, WORK / f"ledger-{harness}.pickle")

            def after(folder, _name, note):
                require(not note, f"{name}: {note}")
                for path in sorted(folder.rglob("*.o")):
                    blob = path.read_bytes()
                    if blob[:4] == b"\x7fELF":
                        scan(blob, wanted, str(path.relative_to(ROOT)))

            builds.append(compare.build(ledger, ROOT / name, 3, after))
        absent = [row["start"] for row in wanted if int(row["start"], 16) not in
                  {item["key"][0] for item in results if item["harness"] == harness}]
        if absent:
            missing.append({"harness": harness, "starts": absent})
            print("MISSING", json.dumps(missing[-1]), flush=True)
    data = {"rows": results, "missing": missing, "builds": builds}
    (HERE / "rebuilds.json").write_text(json.dumps(data, indent=2) + "\n")
    check_rebuilds(rows)
    return {"rebuilt_rows": len(results), "missing": missing}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    target = unwind.load_target()
    rows = classify(target)
    if args.rebuild:
        print(json.dumps(rebuild(target, rows), indent=2))
    if args.report:
        print(json.dumps(report(target), indent=2))
    if args.check or not (args.report or args.rebuild):
        print(json.dumps(check(target), indent=2))


if __name__ == "__main__":
    main()
