#!/usr/bin/env python3
"""RE-009 #3910. Predict all reviewed Storage unwind data before comparing any of it."""
import argparse
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
REVIEW = Path.cwd() / "research/work-items/RE-009-i3910-unwind-review"
sys.path.insert(0, str(REVIEW))
import verify as prior
import archives
import audit
import disjoint
from disjoint import F, H, L
import frames
import metadata
import placement
import predict
import rejects
from scope import NODE, WI, require, scope, sha
import unwind_compare_115 as elf

DIRECTORY = "research/work-items/RE-009-i3910-unwind-tail/"


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def probes(name):
    out = defaultdict(list)
    with (HERE / name).open() as f:
        reader = csv.DictReader(f, delimiter="\t")
        require(reader.fieldnames == ["first_owner", "offset"], "probe input schema")
        for row in reader:
            out[int(row["first_owner"], 16)].append(int(row["offset"]))
    return dict(out)


def validate(image, observed, objects, frozen, compiled, totals):
    records, header, _, _, _ = observed
    require(placement.part(image, H)[1] == header, "full header mismatch")
    for va, frame in compiled.items():
        row = frozen[va]
        reference = image.frame(va)
        require(va + frame["range"] == int(row["end"], 16) == image.fdes[va]["end"], "unexpected code range")
        code = image.body(va, frame["range"])
        require(sha(code) == row["target_sha256"], "text digest")
        frames.bind(objects[va], code, totals)
        routes = frames.route(code, frame, totals)
        require(frames.route(bytes.fromhex(objects[va]["body"]), frame, Counter()) == routes, "route discrepancy")
        rejects.exact(frame, reference)
        require(records[va, F][0] == reference["fde"], "FDE placement")
        require(records.get((va, L), (None,))[0] == reference["lsda_va"], "LSDA placement")
        totals["owners"] += 1
    totals["complete_header_bytes"] = len(header)


def partition(image, records, frozen, totals, controls):
    """Classification is a post-comparison step. Neither prior partition enters placement."""
    present = metadata.prior(image, (REVIEW / "data-scope.tsv").read_text(), totals)
    review = json.loads((REVIEW / "records.json").read_bytes())
    previous = (REVIEW / "layout.bin").read_bytes()
    require(review["node"] == NODE and sha(previous) == review["source_sha256"], "previous layout identity")
    old = {(int(r["start"], 16), r["section"]): r for r in review["windows"]}
    held = {(int(r["owner"], 16), r["section"]): r for r in prior.lines("reserved.tsv")}
    require(len(old) == len(review["windows"]) == 434 and len(held) == 33 and not set(old).intersection(held),
            "incorrect reviewed sets")
    listing, entries, layout = [], [], bytearray()
    used = set()
    for key, (at, raw, method) in sorted(records.items(), key=lambda item: item[1][0]):
        va, section = key
        row = frozen[va]
        kind = metadata.SECTIONS[section]
        p = image._offset(section, at)
        reference = image.data[p:p + len(raw)]
        require(raw == reference, "different metadata bytes")
        span = range(at, at + len(raw))
        require(not used.intersection(span), "overlapping prediction")
        used.update(span)
        totals[kind + "_records"] += 1
        totals[kind + "_bytes"] += len(raw)
        if disjoint.fully_registered(present, at, len(raw)):
            status = "baseline"
        elif key in old:
            status = "review"
            prev = old.pop(key)
            require((prev["address"], prev["size"], prev["allocation"], prev["owner"]) ==
                    (at, len(raw), row["allocation"], row["window"]), "different sealed review allocation")
            off = prev["source_offset"]
            require(previous[off:off + len(raw)] == raw and sha(raw) == prev["source_sha256"] == prev["target_sha256"],
                    "different sealed review bytes")
        else:
            status = "tail"
            prev = held.pop(key)
            require(int(prev["address"], 16) == at and int(prev["bytes"]) == len(raw), "different holdout")
            entries.append(dict(start=hex(va), owner=row["window"], allocation=row["allocation"], section=section,
                                address=at, size=len(raw), source_offset=len(layout), placement=method,
                                source_sha256=sha(raw), target_sha256=sha(reference)))
            layout.extend(raw)
            totals["tail_" + kind] += 1
            totals["tail_" + row["allocation"] + "_records"] += 1
            totals["tail_" + row["allocation"] + "_bytes"] += len(raw)
        if status != "baseline":
            rejects.flip_all(raw, reference, controls, status + "_single_byte")
        listing.append((hex(va), section, hex(at), len(raw), status, row["allocation"], method, sha(raw), sha(reference)))
        totals[status + "_records"] += 1
        totals[status + "_bytes"] += len(raw)
    require(not old and not held and len(used) == 60071, "incomplete partition")
    require((len(entries), len(layout), len(listing)) == (33, 1788, 1601), "scope mismatch")
    require((totals["header_bytes"], totals["fde_bytes"], totals["lsda_bytes"]) == (4792, 37868, 17411),
            "metadata byte totals")
    info = dict(node=NODE, source_sha256=sha(layout), poison=["00", "cc"], masks=[],
                semantic_probes_sha256=sha((HERE / "probes.tsv").read_bytes()), windows=entries)
    return bytes(layout), encoded(info), listing


def inputs():
    names = ["scope.tsv", "recipes.tsv", "sources.tsv", "compiler.jsonl", "rejected.jsonl",
             "data-scope.tsv", "records.json", "layout.bin", "reserved.tsv", "projection.tsv", "repacked.py"]
    names.extend(n + ".py" for n in ("verify", "archives", "scope", "metadata", "disjoint", "placement",
                                     "frames", "history", "rejects"))
    hashes = dict(archives.READ)
    for name in names:
        filename = REVIEW / name
        hashes[str(filename.relative_to(WI))] = sha(filename.read_bytes())
    return "".join(f"{digest}  ../{p}\n" for p, digest in sorted(hashes.items())).encode()


def inspect():
    require(elf.SHA256 == NODE, "node identity")
    totals, controls = Counter(), Counter()
    frozen = scope()
    objects, _, _ = prior.compiler(frozen, None, totals)
    compiled = {a: frames.compile_frame(r) for a, r in objects.items()}
    image = elf.load_target()
    strict, relaxed = probes("probes.tsv"), probes("with-alignment.tsv")
    result, secondary, erased = predict.simultaneous(image, compiled, strict, relaxed)
    # The predictions and simultaneous erasure controls have finished.
    # Inspect the intact reference, earlier coverage and discovery pool now.
    validate(image, result, objects, frozen, compiled, totals)
    extras, stats = audit.discover(image, result, strict, relaxed, controls)
    records, _, runs, intervals, witnesses = result
    layout, evidence, listing = partition(image, records, frozen, totals, controls)
    overlaps = audit.overlaps(records)
    totals.update(stats)
    totals.update(erased_bytes=erased, frame_runs=len(runs), table_runs=len(intervals),
                  semantic_witnesses=len(witnesses), relaxed_witnesses=len(secondary))
    for name, trials in (("semantic", witnesses), ("relaxed", secondary)):
        controls[name + "_omission_ambiguous"] = sum(r[4] > 1 for r in trials)
        controls[name + "_value_ambiguous"] = sum(r[6] > 1 for r in trials)
    require((len(witnesses), len(secondary), len(extras)) == (123, 117, 126), "unexpected observations")
    witness_header = "first_owner\toffset\taddress\tobserved_hex\twithout_probe\tchanged_hex\twith_changed_value"
    summary = dict(node=NODE, totals=dict(totals), controls=dict(controls))
    return {
        "records.json": evidence, "layout.bin": layout, "summary.json": encoded(summary), "inputs.sha256": inputs(),
        "all.tsv": prior.as_tsv("owner\tsection\taddress\tbytes\tset\tallocation\tplacement"
                                "\tcompiler_placed_sha256\ttarget_sha256", listing),
        "frames.tsv": prior.as_tsv("cie\tleft\tright\tfirst_owner\tlast_owner\towners\tlow\thigh", runs),
        "intervals.tsv": prior.as_tsv("left\tright\tfirst_owner\tlast_owner\towners\tlow\thigh"
                                     "\tslack_words\tunconstrained_paths\tobservations", intervals),
        "outside.tsv": prior.as_tsv("first_owner\taddress\tbytes\taligned_bytes\ttarget_sha256", extras),
        "overlaps.tsv": prior.as_tsv("id\taddress\tpieces\tbytes\tsource\toffset\tpredicted_sha256\tother_sha256",
                                     overlaps),
        "witnesses.tsv": prior.as_tsv(witness_header, witnesses),
        "with-alignment-controls.tsv": prior.as_tsv(witness_header, secondary),
    }, summary


def additions(evidence):
    parsed = json.loads(evidence)
    output = metadata.additions(evidence)
    path, source = DIRECTORY + "records.json", DIRECTORY + "layout.bin"
    output["evidence_sha256"] = {path: sha(evidence), source: parsed["source_sha256"]}
    for row in output["data_windows"]:
        row["id"] = row["id"].replace("-unwind-", "-unwind-tail-")
        row["source"]["path"] = source
        row["evidence"] = path
        row["source_kind"] = "Rust compiler unwind records placed by ordered intervals and disjoint outside bytes"
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    flags = parser.add_mutually_exclusive_group()
    flags.add_argument("--export", type=Path, help="write regenerated reports to a fresh directory")
    flags.add_argument("--additions", action="store_true", help="emit only the 33 data candidates as JSON")
    args = parser.parse_args()
    reports, summary = inspect()
    if args.export:
        args.export.mkdir(parents=True)
        for name, content in reports.items():
            (args.export / name).write_bytes(content)
    else:
        for name, content in reports.items():
            require((HERE / name).read_bytes() == content, f"stale file {name}")
    if args.additions:
        print(encoded(additions(reports["records.json"])).decode(), end="")
        return
    print("Linux x86-64 node #115", NODE)
    print("Scope SHA-256", sha((REVIEW / "scope.tsv").read_bytes()))
    print(json.dumps(summary, sort_keys=True))
    for name, content in sorted(reports.items()):
        print(sha(content), name)
    print("PASS all 1,601 predictions match the authenticated reference after both simultaneous erasures")


if __name__ == "__main__":
    main()
