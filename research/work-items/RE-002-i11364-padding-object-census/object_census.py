#!/usr/bin/env python3
"""RE-002 #11364: fresh-object census for every selected padding candidate.

--census             rebuild selected harnesses (all unless --harness limits them).
--harness ID ...     restrict a census run; useful for resuming an interrupted run.
--report             regenerate directions.tsv and summary.json from committed inputs.
--check              verify static classifications, census consistency, prior controls and
                     any retained-object authentication claims.

Objects are compiled statically and inspected, never linked into or run as the captured node.
Rows with null object_sha256 are historical observations, not replayable object evidence.
"""
import argparse
import csv
import hashlib
import json
import os
import shutil
import sys
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = ROOT / "research/work-items/RE-002-node115-unwind-comparison"
WORK = Path(os.environ.get("CENSUS_WORK", ROOT / "work/i11364-padding-object-census"))
CENSUS_PATH = Path(os.environ.get("CENSUS_OUT", HERE / "census.json"))
OBJECTS = HERE / "objects"
OBJECT_PREFIX = f"research/work-items/{HERE.name}/objects"
PRIOR_ROW_KEYS = {
    ("15472b0", 153),
    ("1454c30", 40),
    ("2f1e360", 40),
    ("5cf0700", 40),
    ("2f1da70", 40),
}
PRIOR_MISSING_KEYS = {("47510a0", 40), ("5cae530", 40)}
PRIOR_POSITION_FIELDS = (
    "key", "direction", "fde_position", "object_fdes", "last_fde", "rebuild_marked",
    "rebuild_fde_section_offset", "rebuild_fde_offset_mod8", "node_fde_va", "node_fde_va_mod8",
    "rebuild_cfa_bytes", "node_cfa_bytes",
)
BASIS = "c6aea93ba7c9daa7181f60b3b2fa874d5e3b010b"
SELECTION_BASIS = "375aeb7a680b955d7e2fa2a18e270c2dd7e7dec9"
SELECTION_RESULTS_SHA256 = "c1e44e80f8a69dffde3f998d13c484d14a5755d1bb59bc8c1fc030fad2457742"
PRIOR = "314a354bd042426eed48756a66c2e5f99fa311b5"
FIELDS = ("start", "direction", "node_fde_va", "candidate_record", "harness", "symbol", "node_cfa_bytes", "group")
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(SOURCE))
import unwind_compare_115 as unwind  # noqa: E402
import compare  # noqa: E402


def require(ok, message):
    if not ok:
        raise ValueError(message)


def classify(target):
    with (HERE / "selection.tsv").open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    selected = {(row["start"], row["harness"], row["candidate_record"]) for row in rows}
    require(len(rows) == 149 and len(selected) == 149, "fixed census selection")
    for row in rows:
        start = int(row["start"], 16)
        frame = target.frame(start)
        node_padded = unwind.trimmed(frame["cfa"]) != frame["cfa"]
        direction = "node-padded" if node_padded else "rebuild-padded"
        require(row["direction"] == direction, f'{row["start"]}: selected direction')
        require(int(row["node_fde_va"], 16) == frame["fde"], f'{row["start"]}: selected node FDE')
        require(int(row["node_cfa_bytes"]) == len(frame["cfa"]), f'{row["start"]}: selected node CFA size')
        candidate = dict(frame)
        candidate["cfa"] = unwind.trimmed(frame["cfa"]) if node_padded else frame["cfa"] + bytes(4)
        require(compare.digest(candidate) == row["candidate_record"], f'{row["start"]}: candidate record hash')
        require(unwind.differences(candidate, frame) == ["cfa"], f'{row["start"]}: not only CFA padding')
        require(unwind.trimmed(candidate["cfa"]) == unwind.trimmed(frame["cfa"]),
                f'{row["start"]}: unpadded CFA program')
    rows.sort(key=lambda row: (int(row["start"], 16), int(row["harness"]), row["candidate_record"]))
    return rows


def census_data():
    return json.loads(CENSUS_PATH.read_text()) if CENSUS_PATH.exists() else {"rows": [], "missing": [], "builds": []}


def save_census(data):
    data["rows"].sort(key=lambda row: (int(row["start"], 16), row["harness"]))
    data["missing"].sort(key=lambda row: row["harness"])
    data["builds"].sort(key=lambda row: row["group"])
    CENSUS_PATH.parent.mkdir(parents=True, exist_ok=True)
    CENSUS_PATH.write_text(json.dumps(data, indent=2) + "\n")


def groups(rows, _harnesses):
    out = defaultdict(list)
    for row in rows:
        out[row["group"]].append(row)
    return dict(sorted(out.items()))


def prepare_native(name):
    if name != "work/native/rocksdb0210-zlib131":
        return
    path = ROOT / name
    if not path.exists():
        shutil.copytree(ROOT / "research/work-items/RE-002-node115-native-libs-wave2-census/rocksdb0210", path)
    shutil.copyfile(ROOT / "research/work-items/RE-002-node115-rocksdb-snappy-source-link/rocksdb-zlib131.lock",
                    path / "Cargo.lock")


def rebuild(target, rows, harnesses, selected=None):
    compare.WORK = WORK
    data = census_data()
    for name, wanted in groups(rows, harnesses).items():
        ids = sorted({int(row["harness"]) for row in wanted})
        if selected and not set(ids) & selected:
            continue
        print("BUILD", name, "harnesses", ids, "rows", len(wanted), flush=True)
        found = []
        build = {"group": name, "harnesses": ids, "name": name.removesuffix("@16"), "note": ""}

        def scan(blob, source):
            obj = unwind.Object(blob)
            places = list(obj.frame_places())
            for names, shndx, offset, size in obj.functions():
                for row in wanted:
                    key = (int(row["start"], 16), row["symbol"], row["candidate_record"])
                    if key in {tuple(item["key"]) for item in found}:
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
                    found.append({
                        "key": key,
                        "start": row["start"],
                        "harness": int(row["harness"]),
                        "direction": row["direction"],
                        "object": source,
                        "object_sha256": None,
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

        actual = name.removesuffix("@16")
        env_keys = ("CARGO_PROFILE_RELEASE_OPT_LEVEL", "CARGO_PROFILE_RELEASE_LTO",
                    "CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS", "CARGO_PROFILE_RELEASE_CODEGEN_UNITS")
        old_env = {key: os.environ.get(key) for key in env_keys}
        try:
            prepare_native(actual)
            if name.endswith("@16"):
                os.environ.update(CARGO_PROFILE_RELEASE_OPT_LEVEL="3", CARGO_PROFILE_RELEASE_LTO="thin",
                                  CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS="true",
                                  CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16")
            if actual.endswith(".rs"):
                output = WORK / f'probe-{ids[0]}.o'
                output.parent.mkdir(parents=True, exist_ok=True)
                blob, note = compare.compile_file(ROOT / actual, output)
                build.update(kind="rustc", note=note)
                require(blob and not note, f"{actual}: {note}")
                scan(blob, str(output.relative_to(ROOT)))
            else:
                ledger_path = WORK / f'ledger-{hashlib.sha256(name.encode()).hexdigest()[:16]}.pickle'
                ledger = compare.Ledger(target, ledger_path)

                def after(folder, _name, note):
                    for path in sorted(folder.rglob("*.o")):
                        blob = path.read_bytes()
                        if blob[:4] == b"\x7fELF":
                            scan(blob, str(path.relative_to(ROOT)))

                build.update(compare.build(ledger, ROOT / actual, 3, after))
                build.update(group=name, harnesses=ids)
        except Exception as error:
            build["error"] = f"{type(error).__name__}: {error}"
        finally:
            for key, value in old_env.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

        data["rows"] = [row for row in data["rows"] if row["harness"] not in ids] + found
        data["missing"] = [row for row in data["missing"] if row["harness"] not in ids]
        for harness in ids:
            absent = [row["start"] for row in wanted if int(row["harness"]) == harness and
                      int(row["start"], 16) not in {item["key"][0] for item in found if item["harness"] == harness}]
            if absent:
                data["missing"].append({"harness": harness, "starts": absent})
        data["builds"] = [row for row in data["builds"] if row["group"] != name] + [build]
        save_census(data)
        print("RESULT", name, "reproduced", len(found), "note", build.get("note", ""),
              "error", build.get("error", ""), flush=True)
    return data


def prior_data():
    return json.loads((HERE / "prior-rebuilds.json").read_text())


def authenticate_object(row):
    """Validate an observation path and authenticate retained bytes when claimed."""
    name = row.get("object")
    require(type(name) is str and name, f'{row["start"]}: object path')
    relative = PurePosixPath(name)
    require(not relative.is_absolute() and str(relative) == name and
            all(part not in {"", ".", ".."} for part in relative.parts),
            f'{row["start"]}: object path')
    require("object_sha256" in row, f'{row["start"]}: object authentication marker')
    digest = row["object_sha256"]
    if digest is None:
        require(relative.parts[0] == "work", f'{row["start"]}: unretained object path')
        return False
    require(type(digest) is str and len(digest) == 64 and
            all(char in "0123456789abcdef" for char in digest),
            f'{row["start"]}: object hash format')
    prefix = PurePosixPath(OBJECT_PREFIX)
    require(relative.parent == prefix, f'{row["start"]}: retained object path')
    path = OBJECTS / relative.name
    require(not OBJECTS.is_symlink() and OBJECTS.is_dir() and
            not path.is_symlink() and path.is_file(), f'{row["start"]}: retained object missing')
    actual = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            actual.update(block)
    require(actual.hexdigest() == digest, f'{row["start"]}: object hash mismatch')
    return True


def check_prior(rows, data):
    prior = prior_data()
    require(len(prior["rows"]) == 5, "prior rebuild count")
    prior_keys = [(row["start"], row["harness"]) for row in prior["rows"]]
    require(len(set(prior_keys)) == len(prior_keys), "duplicate prior rebuild rows")
    require(set(prior_keys) == PRIOR_ROW_KEYS, "prior rebuild rows")
    selected = {row["start"]: row for row in rows}
    current = {(row["start"], row["harness"]): row for row in data["rows"]}
    for old in prior["rows"]:
        authenticate_object(old)
        key = (old["start"], old["harness"])
        require(old["start"] in selected and
                int(selected[old["start"]]["harness"]) == old["harness"],
                f'prior candidate absent from current padding rows: {old["start"]}')
        require(key in current, f"prior fresh row missing: {key}")
        fresh = current[key]
        for field in PRIOR_POSITION_FIELDS:
            require(old.get(field) == fresh.get(field),
                    f'{old["start"]}: prior fresh row field {field}')
    counter = next(row for row in prior["rows"] if row["start"] == "5cf0700")
    require(counter["last_fde"] and not counter["rebuild_marked"], "prior final-unmarked counterexample")
    require((counter["rebuild_fde_section_offset"] + 16 + counter["rebuild_cfa_bytes"]) % 8 == 0,
            "prior counterexample alignment")
    prior_missing = {(start, row["harness"]) for row in prior["missing"] for start in row["starts"]}
    require(prior_missing == PRIOR_MISSING_KEYS, "prior missing candidates")
    current_missing = {(start, row["harness"]) for row in data["missing"] for start in row["starts"]}
    for start, harness in prior_missing:
        require(start in selected and int(selected[start]["harness"]) == harness,
                f"prior candidate absent from current padding rows: {start}")
        require((start, harness) in current_missing and (start, harness) not in current,
                f"prior missing candidate is not a fresh miss: {start}")
    return prior


def check_census(rows, data):
    by_start = {row["start"]: row for row in rows}
    seen = set()
    for row in data["rows"]:
        want = by_start[row["start"]]
        key = (row["start"], row["harness"])
        require(key not in seen, f"duplicate census row: {key}")
        seen.add(key)
        require(row["key"] == [int(want["start"], 16), want["symbol"], want["candidate_record"]],
                f'{row["start"]}: selected symbol and record')
        authenticate_object(row)
        require(1 <= row["fde_position"] <= row["object_fdes"], f'{row["start"]}: FDE index')
        require(row["node_fde_va_mod8"] == row["node_fde_va"] % 8, f'{row["start"]}: node residue')
        require(row["rebuild_fde_section_offset"] >= 0 and row["rebuild_fde_section_offset"] % 4 == 0,
                f'{row["start"]}: unaligned rebuild FDE')
        delta = 4 if want["direction"] == "rebuild-padded" else -4
        require(row["rebuild_cfa_bytes"] == int(want["node_cfa_bytes"]) + delta,
                f'{row["start"]}: padding length')
        require(row["direction"] == want["direction"], f'{row["start"]}: census direction')
        require(row["rebuild_marked"] == (row["direction"] == "rebuild-padded"),
                f'{row["start"]}: census marker')
        require(row["rebuild_fde_section_offset"] % 8 == row["rebuild_fde_offset_mod8"],
                f'{row["start"]}: census offset')
        require(row["node_cfa_bytes"] == int(want["node_cfa_bytes"]), f'{row["start"]}: node CFA size')
        require(row["node_fde_va"] == int(want["node_fde_va"], 16), f'{row["start"]}: node FDE VA')
        require(row["last_fde"] == (row["fde_position"] == row["object_fdes"]),
                f'{row["start"]}: object position')
        require(not row["rebuild_marked"] or row["last_fde"], f'{row["start"]}: marked non-final FDE')
        if row["last_fde"]:
            end = row["rebuild_fde_section_offset"] + 16 + row["rebuild_cfa_bytes"]
            require(end % 8 == 0, f'{row["start"]}: final FDE end alignment')
            if row["rebuild_marked"]:
                require((end - 4) % 8 == 4, f'{row["start"]}: four-byte final padding requirement')
    missing_list = [(start, row["harness"]) for row in data["missing"] for start in row["starts"]]
    missing = set(missing_list)
    require(len(missing) == len(missing_list), "duplicate missing census rows")
    require(not missing & seen, "missing and reproduced census rows overlap")
    expected = {(row["start"], int(row["harness"])) for row in rows}
    require(seen | missing == expected, "reproduced and missing rows do not cover the padding ledger")
    check_prior(rows, data)
    return seen


def summary(rows, harnesses):
    data = census_data()
    prior = prior_data()
    positions = Counter(f'{row["direction"]}:{"final" if row["last_fde"] else "nonfinal"}'
                        for row in data["rows"])
    failed = {row["group"] for row in data["builds"]
              if row.get("error") or row.get("note", "").startswith("error")}
    failed_ids = {int(row["harness"]) for name, wanted in groups(rows, harnesses).items()
                  if name in failed for row in wanted}
    missing = sum(len(row["starts"]) for row in data["missing"])
    error_missing = sum(len(row["starts"]) for row in data["missing"] if row["harness"] in failed_ids)
    authenticated = sum(row["object_sha256"] is not None for row in data["rows"])
    return {
        "target_sha256": unwind.SHA256,
        "basis_commit": BASIS,
        "selection_basis_commit": SELECTION_BASIS,
        "selection_results_sha256": SELECTION_RESULTS_SHA256,
        "selection_sha256": hashlib.sha256((HERE / "selection.tsv").read_bytes()).hexdigest(),
        "prior_commit": PRIOR,
        "source_results_sha256": hashlib.sha256((SOURCE / "results.tsv").read_bytes()).hexdigest(),
        "padding_rows": len(rows),
        "directions": dict(sorted(Counter(row["direction"] for row in rows).items())),
        "selected_harnesses": len({row["harness"] for row in rows}),
        "build_groups": len(groups(rows, harnesses)),
        "attempted_groups": len(data["builds"]),
        "reproduced_rows": len(data["rows"]),
        "object_authenticated_rows": authenticated,
        "unretained_observation_rows": len(data["rows"]) - authenticated,
        "missing_rows": missing,
        "missing_after_successful_builds": missing - error_missing,
        "build_error_missing_rows": error_missing,
        "positions": dict(sorted(positions.items())),
        "build_errors": len(failed),
        "build_notes": sum(bool(row.get("note")) and row["group"] not in failed for row in data["builds"]),
        "prior_reproduced_rows": len(prior["rows"]),
        "prior_missing_starts": sorted({start for row in prior["missing"] for start in row["starts"]}),
        "sysroot_padding_rule": compare.padding_rule(),
    }


def build_table(rows, harnesses):
    data = census_data()
    builds = {row["group"]: row for row in data["builds"]}
    table = []
    for name, wanted in groups(rows, harnesses).items():
        ids = sorted({int(row["harness"]) for row in wanted})
        build = builds.get(name, {})
        table.append({
            "group": name,
            "harnesses": " ".join(map(str, ids)),
            "expected_rows": str(len(wanted)),
            "reproduced_rows": str(sum(row["harness"] in ids for row in data["rows"])),
            "missing_rows": str(sum(len(row["starts"]) for row in data["missing"] if row["harness"] in ids)),
            "note": build.get("note", ""),
            "error": build.get("error", ""),
        })
    return table


def report(rows, harnesses):
    with (HERE / "directions.tsv").open("w") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS, delimiter="\t", lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    fields = ("group", "expected_rows", "reproduced_rows", "missing_rows", "note", "error", "harnesses")
    with (HERE / "builds.tsv").open("w") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, delimiter="\t", lineterminator="\n")
        writer.writeheader()
        writer.writerows(build_table(rows, harnesses))
    out = summary(rows, harnesses)
    (HERE / "summary.json").write_text(json.dumps(out, indent=2) + "\n")
    return out


def check(rows, harnesses):
    with (HERE / "directions.tsv").open() as stream:
        saved = list(csv.DictReader(stream, delimiter="\t"))
    require(rows == saved, "directions.tsv drift")
    with (HERE / "builds.tsv").open() as stream:
        saved_builds = list(csv.DictReader(stream, delimiter="\t"))
    require(build_table(rows, harnesses) == saved_builds, "builds.tsv drift")
    data = census_data()
    expected_groups = set(groups(rows, harnesses))
    attempted_groups = [row["group"] for row in data["builds"]]
    require(len(attempted_groups) == len(set(attempted_groups)), "duplicate attempted build groups")
    require(set(attempted_groups) == expected_groups, "attempted build groups do not cover the padding ledger")
    by_group = groups(rows, harnesses)
    for build in data["builds"]:
        expected = sorted({int(row["harness"]) for row in by_group[build["group"]]})
        require(build["harnesses"] == expected, f'{build["group"]}: build harness IDs')
    reproduced = check_census(rows, data)
    require(summary(rows, harnesses) == json.loads((HERE / "summary.json").read_text()), "summary.json drift")
    return {"padding_rows": len(rows), "reproduced_rows": len(reproduced),
            "missing_rows": sum(len(row["starts"]) for row in data["missing"]),
            "attempted_groups": len(data["builds"])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--census", action="store_true")
    parser.add_argument("--harness", type=int, nargs="+", default=[])
    parser.add_argument("--report", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    target = unwind.load_target()
    rows = classify(target)
    harnesses = {}  # Build-group paths are pinned in selection.tsv; current numeric IDs may be reused.
    if args.census:
        data = rebuild(target, rows, harnesses, set(args.harness))
        print("CENSUS", json.dumps({"rows": len(data["rows"]),
              "missing": sum(len(row["starts"]) for row in data["missing"])}), flush=True)
    if args.report:
        print(json.dumps(report(rows, harnesses), indent=2))
    if args.check or not (args.census or args.report):
        print(json.dumps(check(rows, harnesses), indent=2))


if __name__ == "__main__":
    main()
