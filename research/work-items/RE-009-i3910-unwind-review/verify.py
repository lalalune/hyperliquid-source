#!/usr/bin/env python3
"""RE-009 #3910 Storage. Static node #115 verification from repository root."""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path

import archives
import frames
import history
import metadata
import placement
import rejects
from scope import HERE, NODE, ROOT, WI, load_registry, require, scope, sha, snapshot
import unwind_compare_115 as elf
from byte_progress import unique_object
from unwind_registry import frame_digest

COLLECTOR = 0x23702c0
OWNER = "RE-009-i3910-dep-twin-callee"


def as_tsv(header, rows):
    lines = [header]
    for row in rows:
        fields = list(map(str, row))
        require(all("\t" not in cell and "\n" not in cell for cell in fields), "TSV cell")
        lines.append("\t".join(fields))
    return ("\n".join(lines) + "\n").encode()


def lines(name):
    with (HERE / name).open() as file:
        return list(csv.DictReader(file, delimiter="\t"))


def jsonl(path):
    return [json.loads(line, object_pairs_hook=unique_object) for line in path.read_bytes().splitlines()]


def compiler(scope_rows, folder, counts):
    jobs = {r["name"]: r for r in lines("recipes.tsv")}
    rows = jsonl(HERE / "compiler.jsonl")
    positive = {r["start"]: r for r in rows}
    require(len(positive) == len(rows), "duplicate compiler input")
    rows = jsonl(HERE / "rejected.jsonl")
    negative = {(r["start"], r["recipe"], r["result"]): r for r in rows}
    require(len(negative) == len(rows) and all(int(r["start"], 16) in scope_rows for r in rows),
            "duplicate or unrelated reject")
    if folder:
        # Hash suffixes, aliases and the rank of nonterminal functions may
        # vary. The actual unplaced bytes, fields and all frame data may not.
        rebuilt = {}
        for job in jobs:
            for row in jsonl(folder / (job + ".jsonl")):
                if row["result"] == "equal":
                    rebuilt[job, row["start"]] = row
        for key, row in positive.items():
            new = rebuilt[row["recipe"], key]
            names = ("body", "fields", "size", "cie", "personality", "cfa", "section")
            require(all(row[k] == new[k] for k in names), f"rebuild differs at {key}")
            frames.compile_frame(new)
        print("Repeated Linux ET_REL captures", len(positive))
    records, origins = {}, {}
    require(all(r["recipe"] in jobs and r["result"] != "equal" for r in rows), "reject source")
    for ref in lines("sources.tsv"):
        key, source, text = ref["start"], ref["frame_source"], ref["text_source"]
        a = int(key, 16)
        require(a not in records and a in scope_rows, "duplicate or unrelated source")
        if source.startswith("+"):
            name = source[1:]
            obj = positive.pop(key)
            require(name in jobs and obj["recipe"] == name and obj["result"] == "equal" and text == "-",
                    "compiler source")
            counts["fresh"] += 1
        else:
            obj = archives.unplaced(text, archives.retrieve(source), negative)
            counts["older"] += 1
            counts["separate_text"] += text != "-"
        records[a], origins[a] = obj, (source, text)
    require(not positive and list(records) == list(scope_rows), "unmatched source inventory")
    return records, origins, negative


def collector(predicted, compiled, image, header, live):
    """Check the independently rebuilt registration, including its three unwind data windows."""
    item, frame = predicted[COLLECTOR], compiled[COLLECTOR]
    at = 12 + 8 * item["index"]
    pieces = [
        (".eh_frame_hdr", image.secs[".eh_frame_hdr"]["address"] + at, header[at:at + 8]),
        (".eh_frame", item["fde"], item["encoded"]),
        (".gcc_except_table", item["lsda"], frame["lsda"]),
    ]
    other = archives.document(OWNER + "/records")
    require(other["start"] == COLLECTOR and other["end"] == COLLECTOR + frame["range"]
            and len(other["data_windows"]) == 3, "collector export")
    raw = archives.read(WI / OWNER / "unwind.bin")
    require(raw == b"".join(piece for _, _, piece in pieces), "independent collector unwind")
    if live:
        rows = [w for w in live if w["target"] == "node115" and w["component"] == "storage"
                and w.get("dependency") == "rust-alloc" and w["evidence"] == f"research/work-items/{OWNER}/records.json"]
        require(len(rows) == 3, "collector registration count")
    offset = 0
    for (kind, address, piece), r in zip(pieces, other["data_windows"]):
        identity = (kind, address, len(piece), sha(piece), offset)
        require((r["section"], r["address"], r["size"], r["target_body_sha256"], r["source_offset"]) == identity
                and r["body_sha256"] == sha(piece), "collector export fields")
        if live:
            w, = [w for w in rows if w["section"] == kind]
            src = w["source"]
            require((kind, w["address"], w["size"], w["target_body_sha256"], src["offset"]) == identity
                    and src["path"] == f"research/work-items/{OWNER}/unwind.bin"
                    and src["length"] == len(piece) and src["body_sha256"] == sha(piece),
                    "collector registry fields")
        offset += len(piece)
    return offset


def inspect(image, frozen, objects, live):
    totals, controls = Counter(), Counter()
    records, origins, negatives = compiler(frozen, objects, totals)
    compiled = {a: frames.compile_frame(r) for a, r in records.items()}
    positions = placement.reconstruct(image, compiled, totals)
    header = placement.index(image, positions, totals)
    old = history.earlier(compiled, totals)
    table, sites, provenance, comparisons = [], [], [], []
    for va, rec in records.items():
        key, row = hex(va), frozen[va]
        frame, pred = compiled[va], positions[va]
        target = image.frame(va)
        require(va + frame["range"] == int(row["end"], 16) == image.fdes[va]["end"], "window is not one FDE")
        require((pred["fde"], pred["cie"], pred["lsda"]) == (target["fde"], target["cie_va"], target["lsda_va"]),
                "incorrect link prediction")
        rejects.equal_bytes(pred["encoded"], image._record_bytes(pred["fde"]))
        rejects.exact(frame, target)
        code = image.body(va, frame["range"])
        require(sha(code) == row["target_sha256"], "window digest")
        mode, digest, same = frames.bind(rec, code, totals)
        changes, routes = frames.route(code, frame, totals)
        require(frames.route(bytes.fromhex(rec["body"]), frame, Counter()) == (changes, routes),
                "object/reference route disagreement")
        source, text = origins[va]
        table_size = len(frame["lsda"] or b"")
        tail = frame["cfa"]
        nops = len(tail) - elf.program_end(tail)
        totals["fde_bytes"] += len(pred["encoded"])
        totals["cfa_bytes"] += len(tail) - 1 - tail[0]
        totals["text_bytes"] += len(code)
        totals["functions"] += 1
        totals["tables"] += bool(table_size)
        totals["table_bytes"] += table_size
        totals["negative_specs"] += (-1,) in (frame["filters"] or {}).values()
        totals["mixed_chains"] += bool(frame["types"])
        totals["zPLR"] += bool(frame["personality"])
        totals["zR"] += frame["personality"] is None
        totals[row["allocation"]] += 1
        provenance.append((key, source, text, rec["symbol"], mode, digest, len(frames.offsets(rec)),
                           same if same is not None else "-", frame_digest(frame)))
        comparisons.extend((key, *prior) for prior in old.get(va, []))
        table.append((key, len(code), pred["index"], hex(pred["left"]), hex(pred["right"]), hex(pred["cie"]),
                      frame["personality"] or "-", hex(pred["fde"]), len(pred["encoded"]), changes, nops,
                      hex(pred["lsda"]) if table_size else "-", table_size, pred["rank"], pred["choices"],
                      len(routes), sum(bool(pad) for _, _, pad, *_ in routes), pred["encoded"].hex(),
                      (frame["lsda"] or b"").hex() or "-"))
        for lo, end, pad, action, chain, calls in routes:
            sites.append((key, hex(va + lo), hex(va + end), hex(va + pad) if pad else "-", action, chain, calls))
    alternatives = rejects.check_alternatives(image, negatives, controls)
    rejects.corrupt(image, records, compiled, positions, header, controls)
    require(totals["functions"] == 599 and totals["first-party"] == 143 and totals["text_bytes"] == 265480,
            "unexpected review scope")
    require(totals["tables"] == 403 and totals["mixed_chains"] == 1 and totals["negative_specs"] == 265,
            "unexpected exception inventory")
    layout, evidence, keep, observations = metadata.independent(image, compiled, frozen, totals)
    data = metadata.live_check(live, image, compiled, positions, evidence) if live else None
    totals["collector_data_bytes"] = collector(positions, compiled, image, header, data)
    reports = {
        "layout.bin": layout,
        "records.json": evidence,
        "reserved.tsv": as_tsv("owner\tsection\taddress\tbytes\treason", keep),
        "witnesses.tsv": as_tsv("section\taddress\tbytes\tpurpose", observations),
        "frames.tsv": as_tsv("start\tbytes\tindex\toutside_left\toutside_right\tcie\tpersonality\tfde\tfde_bytes"
                             "\tcfa_advances\tend_nops\tlsda\tlsda_bytes\ttable_rank\ttables_in_interval"
                             "\tsites\tpad_references\tpredicted_fde_hex\tcompiler_lsda_hex", table),
        "call-sites.tsv": as_tsv("start\tfrom\tuntil_exclusive\tpad\taction\tfilters\tcalls", sites),
        "inventory.tsv": as_tsv("start\tcompiler_source\ttext_export\tsymbol\ttext_form\tcompiler_sha256"
                                "\tfields\traw_equal_bytes\tunwind_digest", provenance),
        "prior.tsv": as_tsv("start\tpacket\tresult\tunwind_digest\tharness\tsymbol", comparisons),
        "alternatives.tsv": as_tsv("start\tsource\trejection\tcfa_byte_delta\tcomparison", alternatives),
        "controls.tsv": as_tsv("control\trejected", sorted(controls.items())),
        "inputs.sha256": "".join(f"{d}  ../{p}\n" for p, d in sorted(archives.READ.items())).encode(),
    }
    summary = dict(target=NODE, totals=dict(totals), controls=dict(controls))
    reports["summary.json"] = (json.dumps(summary, indent=2, sort_keys=True) + "\n").encode()
    return reports, summary


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--registry", action="store_true", help="also require the live Storage allocation")
    parser.add_argument("--objects", type=Path, help="also compare fresh output of rebuild.py")
    parser.add_argument("--export", type=Path, help="write regenerated reports into a fresh directory")
    args = parser.parse_args()
    live = load_registry(ROOT) if args.registry else None
    if live:
        require(snapshot(live) == (HERE / "scope.tsv").read_text(), "live Storage registry changed")
        live = dict(data_windows=live.get("data_windows", []))
    require(elf.SHA256 == NODE, "node identity")
    image = elf.load_target()
    reports, out = inspect(image, scope(), args.objects, live)
    if args.export:
        args.export.mkdir(parents=True)
        for name, data in reports.items():
            (args.export / name).write_bytes(data)
    else:
        for name, data in reports.items():
            require((HERE / name).read_bytes() == data, f"stale {name}")
    print("Node #115 Linux x86-64", NODE)
    print("Scope", "live and frozen" if live else "frozen", sha((HERE / "scope.tsv").read_bytes()))
    print(json.dumps(out, sort_keys=True))
    for name in sorted(reports):
        print(sha(reports[name]), name)
    print("PASS all Storage extents, placed unwind bytes, exception paths and controls")


if __name__ == "__main__":
    main()
