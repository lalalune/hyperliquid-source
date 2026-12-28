#!/usr/bin/env python3
"""RE-002 #11364: classify padding-only unwind differences by object position.

--report   regenerate results.tsv and summary.json from the authenticated node.
--check    verify those files, every record transformation, and the sysroot rule.
--rebuild  rebuild current candidates and compare (use --report to write).
--sv1      compare four additional candidates in an existing compilation.

The captured node is parsed, never executed. Rebuilds compile Rust objects but do not link or run them.
"""
import argparse
import csv
import hashlib
import json
import os
import shutil
import sys
from tempfile import TemporaryDirectory
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = ROOT / "research/work-items/RE-002-node115-unwind-comparison"
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(SOURCE))
import unwind_compare_115 as unwind  # noqa: E402
import compare  # noqa: E402

FIELDS = ("start", "direction", "node_fde_va", "candidate_record", "harness", "symbol", "node_cfa_bytes")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_table(path):
    with path.open() as stream:
        return list(csv.DictReader(stream, delimiter="\t"))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def classify_one(target, row):
    frame = target.frame(int(row["start"], 16))
    node_padded = unwind.trimmed(frame["cfa"]) != frame["cfa"]
    candidate = dict(frame)
    candidate["cfa"] = unwind.trimmed(frame["cfa"]) if node_padded else frame["cfa"] + bytes(4)
    require(compare.digest(candidate) == row["record"], f'{row["start"]}: candidate record hash')
    require(unwind.differences(candidate, frame) == ["cfa"], f'{row["start"]}: not only CFA padding')
    require(unwind.cause(candidate, frame) == "padding", f'{row["start"]}: unpadded CFA program')
    return {
        "start": row["start"],
        "direction": "node-padded" if node_padded else "rebuild-padded",
        "node_fde_va": f'{frame["fde"]:x}',
        "candidate_record": row["record"],
        "harness": row["harness"],
        "symbol": row["symbol"],
        "node_cfa_bytes": str(len(frame["cfa"])),
    }


def classify(target):
    require(digest(SOURCE / "results.tsv") == "e474c6509506e2889031dcfefa2c6a1b69dff99fe09c06e6360cc1b221734f62",
            "bulk ledger changed")
    ledger = {r["start"]: r for r in read_table(SOURCE / "results.tsv")}
    rows = [classify_one(target, r) for r in ledger.values() if r["result"] == "padding"]
    require(len(ledger) == 106143 and len(rows) == 302, "bulk scope")

    # Check each historical hypothesis, even where the new ledger selects another candidate.
    for name, expected in [
        ("prior.tsv", "c9d4a313da34ad74c5d732a1f1d494c51acc48994ebb17e30b2f3c4f4611591d"),
        ("prior-rebuilds.json", "1697537d6d099595baf1f288a79ff292588cb024e1f56d107577a61c98dbfb27"),
        ("prior-summary.json", "cdd944def3b8591438e2c6bbfbdded95a2283e37710485a016b34db6bbb4ce7c"),
    ]:
        require(digest(HERE / name) == expected, "historical " + name)
    old = read_table(HERE / "prior.tsv")
    for row in old:
        require(classify_one(target, dict(row, record=row["candidate_record"])) == row, "prior evidence")
        current = ledger[row["start"]]
        if current["result"] == "equal":
            require(compare.digest(target.frame(int(row["start"], 16))) == current["record"], "new equal")
        else:
            require(current["result"] == "padding" and current["record"] == row["candidate_record"], "same record")
    prior = json.loads((HERE / "prior-rebuilds.json").read_text(encoding="utf-8"))
    check_positions(old, prior)
    counter, = [r for r in prior["rows"] if r["start"] == "5cf0700"]
    require(counter["last_fde"] and not counter["rebuild_marked"], "historical final unmarked FDE")
    return rows


def inputs():
    require(digest(SOURCE / "harnesses.tsv") == "683faf145a4be249304f5c28845f6de9ff0d0d484bc28b6ca28acf5d0d07b3ec"
            and digest(SOURCE / "symbols.tsv") == "05aab772aa4032c12693040582684359be736c1bc09386e6b32bc15fcc39621e",
            "bulk candidate index")
    # Failed builds have multiline notes. Use explicit IDs, never line numbers.
    harnesses = {r["id"]: r["name"] for r in read_table(SOURCE / "harnesses.tsv") if r["id"].isdigit()}
    symbols = dict(line.split("\t", 1) for line in (SOURCE / "symbols.tsv").read_text(encoding="utf-8").splitlines())
    return harnesses, symbols


def rebuild_data():
    return json.loads((HERE / "rebuilds.json").read_text(encoding="utf-8"))


def summary(rows):
    rebuilt = rebuild_data()
    check_rebuilds(rows, rebuilt)
    vendor = json.loads((HERE / "sv1.json").read_text(encoding="utf-8"))
    check_rebuilds(rows, vendor, SV1)
    old = read_table(HERE / "prior.tsv")
    retained = len({r["start"] for r in old} & {r["start"] for r in rows})
    prior = json.loads((HERE / "prior-summary.json").read_text(encoding="utf-8"))
    directions = Counter(row["direction"] for row in rows)
    return {
        "target_sha256": unwind.SHA256,
        "basis_commit": "b157bfe957819a360cfd3322ccc81a57b3fc6d10",
        "source_results_sha256": digest(SOURCE / "results.tsv"),
        "padding_rows": len(rows),
        "directions": dict(sorted(directions.items())),
        "distinct_record_ids": len({r["candidate_record"] for r in rows}),
        "distinct_candidates": len({(r["harness"], r["symbol"], r["candidate_record"]) for r in rows}),
        "prior_comparison": {
            "basis_commit": prior["basis_commit"],
            "padding_rows": len(old),
            "still_padding": retained,
            "now_equal": len(old) - retained,
            "added_padding_rows": len(rows) - retained,
            "final_unmarked_counterexample": "5cf0700",
            "missing_in_prior_build": prior["direct_rebuild"]["missing"],
        },
        "sysroot_padding_rule": compare.padding_rule(),
        "retained_sv1_objects": len(vendor["rows"]),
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
    (HERE / "summary.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    return out


def check_positions(rows, data):
    by_start = {row["start"]: row for row in rows}
    for row in data["rows"]:
        want = by_start[row["start"]]
        require(row["key"][0] == int(row["start"], 16) and row["key"][2] == want["candidate_record"]
                and row["harness"] == int(want["harness"]), "selected candidate")
        require(row["direction"] == want["direction"], f'{row["start"]}: rebuild direction')
        marked = row["direction"] == "rebuild-padded"
        require(row["rebuild_marked"] == marked, f'{row["start"]}: rebuild marker')
        pos = row["rebuild_fde_section_offset"]
        require(pos % 8 == row["rebuild_fde_offset_mod8"], f'{row["start"]}: rebuild offset')
        node_size = int(want["node_cfa_bytes"])
        require(row["node_cfa_bytes"] == node_size and
                row["rebuild_cfa_bytes"] == node_size + (4 if marked else -4), "CFA sizes")
        va = int(want["node_fde_va"], 16)
        require(row["node_fde_va"] == va and row["node_fde_va_mod8"] == va % 8, "node FDE")
        require(1 <= row["fde_position"] <= row["object_fdes"] and
                row["last_fde"] == (row["fde_position"] == row["object_fdes"]), "object position")
        require(not marked or row["last_fde"], "non-final marker")
        end = pos + 16 + row["rebuild_cfa_bytes"]
        require(end % (8 if row["last_fde"] else 4) == 0, "FDE alignment")


SELECTED = (349, 674, 741, 746, 39)
SV1 = (118,)


def check_rebuilds(rows, data, groups=SELECTED):
    harnesses, symbols = inputs()
    check_positions(rows, data)
    selected = {r["start"]: r for r in rows if int(r["harness"]) in groups}
    found = {r["start"] for r in data["rows"]}
    require(len(found) == len(data["rows"]) and found == set(selected) and not data["missing"], "direct scope")
    for r in data["rows"]:
        require(r["key"][1] == symbols[selected[r["start"]]["symbol"]], "current symbol")
        require(r["code_bytes"] >= r["direct_bytes"] >= r["outside_bytes"] > 0, "code evidence")
    require(data["builds"] == [harnesses[str(k)] for k in groups], "selected harnesses")


def check(target):
    rows = classify(target)
    saved = read_table(HERE / "results.tsv")
    require(rows == saved, "results.tsv drift")
    require(summary(rows) == json.loads((HERE / "summary.json").read_text(encoding="utf-8")), "summary.json drift")
    rebuilt = rebuild_data()
    return {"padding_rows": len(rows), "direct_rebuild_rows": len(rebuilt["rows"]),
            "directions": dict(Counter(row["direction"] for row in rows))}


def rebuild(target, rows, sv1=None):
    harnesses, symbols = inputs()
    groups = SV1 if sv1 else SELECTED
    results, missing, builds = [], [], []

    def scan(blob, wanted, source):
        obj = unwind.Object(blob)
        for names, shndx, offset, size in obj.functions():
            for row in wanted:
                start = int(row["start"], 16)
                symbol = symbols[row["symbol"]]
                record = row["candidate_record"]
                if names[0] != symbol:
                    continue
                frame = obj.frame(shndx, offset)
                if not frame or compare.digest(frame) != record or frame["range"] != size:
                    continue
                body, fields = obj.body(shndx, offset, size)
                native = target.body(start, size)
                if not unwind.same_code(body, fields, native) or not obj.relaxed(shndx, offset, body, native):
                    continue
                place = (shndx, offset)
                places = list(obj.frame_places())
                marked = unwind.trimmed(frame["cfa"]) != frame["cfa"]
                require(marked == (row["direction"] == "rebuild-padded"), f'{row["start"]}: direction')
                require(unwind.cause(frame, target.frame(start)) == "padding", f'{row["start"]}: cause')
                code = {
                    "object_sha256": hashlib.sha256(blob).hexdigest(),
                    "code_bytes": size,
                    "direct_bytes": sum(a == b for a, b in zip(body, native)),
                    "outside_bytes": size - sum(width for _, width in fields),
                    "compiler_body_sha256": hashlib.sha256(body).hexdigest(),
                    "node_body_sha256": hashlib.sha256(native).hexdigest(),
                    "fields": [list(f) for f in fields],
                }
                results.append({
                    "key": [start, symbol, record],
                    **code,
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

    for harness in groups:
        wanted = [row for row in rows if int(row["harness"]) == harness]
        name = harnesses[str(harness)]
        print("BUILD", harness, name, flush=True)
        builds.append(name)
        with TemporaryDirectory(prefix="padding-") as tmp:
            base = Path(tmp)
            if name.endswith(".rs"):
                output = base / f"probe-{harness}.o"
                blob, note = compare.compile_file(ROOT / name, output)
                require(blob and not note, f"{name}: {note}")
                scan(blob, wanted, output.name)
            else:
                if harness == 39:
                    crate = base / "crate"
                    for part in ("Cargo.toml", "Cargo.lock", "jem/Cargo.toml"):
                        (crate / part).parent.mkdir(parents=True, exist_ok=True)
                        shutil.copyfile(ROOT / name / part, crate / part)
                    shutil.copytree(ROOT / name / "src", crate / "src")
                    abi = "RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs"
                    (base / abi).parent.mkdir(parents=True)
                    shutil.copyfile(HERE.parent / abi, base / abi)
                    env = dict(os.environ, CARGO_NET_OFFLINE="true",
                               CARGO_TARGET_DIR=str(base / "target"), RUSTFLAGS=compare.FLAGS)
                    note = compare.cargo(crate, env, "build", "-j2", "--release", "--offline", "--locked",
                                         "--target", compare.TRIPLE, "--bin", "probe_sort")
                    require(not note, f"{name}: {note}")
                    folder = base / "target"
                    pattern = "probe_sort-*.o"
                else:
                    folder = sv1
                    pattern = "thinlto_sv1-*.o"
                for path in sorted((folder / compare.TRIPLE / "release/deps").glob(pattern)):
                    blob = path.read_bytes()
                    if any(symbols[r["symbol"]].encode() in blob for r in wanted):
                        scan(blob, wanted, path.name)
        found = {r["start"] for r in results if r["harness"] == harness}
        absent = [row["start"] for row in wanted if row["start"] not in found]
        if absent:
            missing.append({"harness": harness, "starts": absent})
    data = {"rows": results, "missing": missing, "builds": builds}
    check_rebuilds(rows, data, groups)
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--sv1", type=Path, help="Also check retained thinlto_sv1 target directory")
    args = parser.parse_args()
    target = unwind.load_target()
    rows = classify(target)
    for run, filename, objects in ((args.rebuild, "rebuilds.json", None), (args.sv1, "sv1.json", args.sv1)):
        if run:
            data = json.dumps(rebuild(target, rows, objects), indent=2) + "\n"
            if args.report:
                (HERE / filename).write_text(data, encoding="utf-8")
            else:
                require((HERE / filename).read_text(encoding="utf-8") == data, "compiler replay drift " + filename)
    if args.report:
        print(json.dumps(report(target), indent=2))
    if args.check or not (args.report or args.rebuild):
        print(json.dumps(check(target), indent=2))


if __name__ == "__main__":
    main()
