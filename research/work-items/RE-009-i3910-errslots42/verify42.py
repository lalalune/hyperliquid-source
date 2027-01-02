"""Reveal all eleven complete FDEs after freezing both redactions. Export only primary successes."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import subprocess

from predict42 import (HERE, NODE, PRIMARY, PEERS, SCOPE, blind, check, displacements, edge,
                       encode, frame_delta, inputs, link, raw, role, sha, u)
from inputs import reference, source
import byte_progress as bp

BASE = "adc54fc1c17fb4d8795bd575c07a482e92eecb29"
FROZEN = "d82422953912e01ba8ef2045bf9541f8b1800772be20401a29c2669f883562fe"
PREVIOUS = "a93c384442038e5275de07a0f3f468d9bdb4f34ed555113eae7af8e2ca0a6a45"
PREFIX = "research/work-items/RE-009-i3910-errslots42/"


def pins(historical):
    for line in (HERE/"inputs.sha256").read_text().splitlines():
        digest, path = line.split("  ", 1)
        check(digest == sha(Path(path).read_bytes()), "input drift " + path)
    data = (HERE/"previous.json").read_bytes()
    check(sha(data) == PREVIOUS, "historical inputs")
    jobs = json.loads(data)
    check([job["row"]["start"] for job in jobs] == list(PRIMARY), "original primary set")
    if historical:
        shards = {s: json.loads(subprocess.check_output(["git", "show", BASE+":"+s]))["windows"]
                  for s in {job["shard"] for job in jobs}}
        for job in jobs:
            check([r for r in shards[job["shard"]] if r["id"] == job["row"]["id"]] == [job["row"]],
                  "original full row")
    return {job["row"]["start"]: job["row"] for job in jobs}


def change(blob, i):
    return blob[:i]+bytes([blob[i] ^ 1])+blob[i+1:]


def old_history(row, node, compiler, placed, fields):
    history = []
    while row:
        check(row["target"] == "node115" and row["target_body_sha256"] == sha(node)
              and row["component"] == "foundation" and row["dependency"] == "vendored-crates",
              "predecessor target and owner")
        original = source(row["source"], len(node))
        masks = reference(row["relocations"])
        prior = bp.compare(original, node, masks)
        check(prior["relocation_qualified"] and not prior["raw_equal"], "old assessment")
        remaining = {f["offset"]: (f.get("kind", f.get("type")), f["addend"]) for f in masks}
        old = bytearray(placed)
        for pos, info in remaining.items():
            check(info == fields[pos], "old field against Rust ET_REL")
            old[pos:pos+4] = compiler[pos:pos+4]
            check(bp.compare(original, change(node, pos), masks)["relocation_qualified"]
                  and not bp.compare(placed, change(node, pos), [])["relocation_qualified"],
                  "retired mask sensitivity")
        check(original == bytes(old), "entire old candidate from ET_REL plus retained placements")
        history.append(dict(id=row["id"], result=prior, masks=sorted(remaining), body_sha256=sha(original)))
        row = row.get("prior_candidate")
    return history


def frame_check(t, addr, m, peers):
    delta = frame_delta(t, addr, m)
    # Linked-only address metadata has no ET_REL counterpart.
    keys = {"fde", "lsda_va", "cie_va"}
    check(set(delta["differences"]) == keys, "full owner frame " + hex(addr))
    for name, witness in peers.items():
        diff = witness["frame"]
        check(set(diff["differences"]) <= keys | {"cfa"} and diff.get("program_equal", True),
              "disjoint witness unwind " + name)
    native = t.frame(addr)
    check(native["start"] == addr and native["range"] == m["size"], "exact FDE")
    return dict(metadata={k: hex(native[k]) for k in sorted(keys)}, normalized=m["frame"])


def alternative_controls(evidence, placed, target):
    rejected = 0
    for f in evidence["fields"]:
        where = int(f["destination"], 16)
        alternatives = {where+1}
        for group in (evidence["helper_alternatives"], evidence.get("literal", {}).get("messages", []),
                      evidence.get("literal", {}).get("locations", [])):
            if hex(where) in group:
                alternatives.update(int(item, 16) for item in group)
        for dest in sorted(alternatives-{where}):
            data = bytearray(placed)
            site = f["offset"]
            struct.pack_into("<i", data, site, dest+f["addend"]-int(evidence["root"], 16)-site)
            check(not bp.compare(bytes(data), target, [])["relocation_qualified"], "wrong placement")
            rejected += 1
    return rejected


def io_trials(t, a, node, m, control):
    trials = {}
    for variant, ty in (("main", m), ("control", control)):
        owner = ty["methods"][0]
        references = [edge(a, node, f) for f in owner["fields"] if "std..io..error" in f["symbol"]]
        check(len(references) == 2 and references[0] == references[1], "normal and exceptional I/O call")
        child = references[0]
        n = t.fdes[child]["end"]-child
        callee = t.body(child, n)
        model = ty["payload"][0]
        trials[variant] = dict(owner_differences=displacements(node, owner), callee=hex(child),
                               callee_size=n, callee_sha256=sha(callee), model_size=model["size"],
                               model_sha256=model["sha256"],
                               child_match=bp.compare(raw(model), callee, model["fields"])
                               if n == model["size"] else None)
    return trials


def reveal(plan, previous):
    t = u.load_target()
    check(sha(t.data) == NODE, "node #115")
    models, _, control = inputs()
    totals, held = Counter(), Counter()
    results = []
    output = bytearray()
    for item in plan["records"]:
        a = int(item["root"], 16)
        primary = a in PRIMARY
        counts = totals if primary else held
        m = models[item["profile"]]
        owner = m["methods"][0]
        compiled = raw(owner)
        witness = {role(f): f["witnesses"] for f in item["fields"]}
        placed, fields = link(a, owner, witness)
        check(fields == item["fields"] and sha(placed) == item["placed_sha256"], "unchanged prediction")
        n = SCOPE[a]
        check(t.fdes[a]["end"] == a+n and n == len(placed), "exact FDE and full compiler body")
        actual = t.body(a, n)
        baseline = bp.compare(compiled, actual, owner["fields"])
        result = bp.compare(placed, actual, [])
        unwind = frame_check(t, a, owner, item["siblings"])
        resolved = [dict(offset=f["offset"], kind=f["kind"], symbol=f["symbol"],
                         predicted=f["destination"], observed=hex(edge(a, actual, f))) for f in fields]
        missed = [x["offset"] for x in resolved if x["predicted"] != x["observed"]]
        counts.update(windows=1, bytes=n, raw_equal=result["raw_equal_bytes"],
                      exact=int(result["raw_equal"]), fields=len(resolved), addresses=len(resolved)-len(missed),
                      proven_frames=1, compiler_masks=4*len(fields), compiler_raw=baseline["raw_equal_bytes"])
        record = dict(start=a, size=n, primary=primary, target_sha256=sha(actual), profile=item["profile"],
                      fields=resolved, frame=unwind, raw=baseline, placement=result,
                      source_sha256=sha(placed), compiler_sha256=sha(compiled))
        if item["profile"] == "io":
            trial = io_trials(t, a, actual, m, control)
            record["alternative_io"] = trial
            check(trial["main"]["model_size"] == 207 and trial["control"]["model_size"] == 206,
                  "I/O profile challenge")
            if missed:
                check(trial["control"]["owner_differences"] == []
                      and trial["control"]["child_match"]["relocation_qualified"], "actual MOV variant")
            else:
                check(trial["control"]["owner_differences"] == [23, 58] and trial["main"]["callee_size"] == 209
                      and item["io_payload"]["start"] == trial["main"]["callee"], "actual LEA variant")
        if primary:
            check(result["raw_equal"] and result["relocation_bytes"] == 0 and not missed, "primary full placement")
            old = previous[a]
            history = old_history(old, actual, compiled, placed,
                                  {f["offset"]: (f["kind"], f["addend"]) for f in fields})
            record.update(id=old["id"], source_offset=len(output), history=history)
            output.extend(placed)
            prior = history[0]["result"]
            wrong = alternative_controls(item, placed, actual)
            for i in range(n):
                check(not bp.compare(placed, change(actual, i), [])["relocation_qualified"], "single byte control")
            totals.update(old_raw=prior["raw_equal_bytes"], old_masks=prior["relocation_bytes"],
                          old_field_controls=len(history[0]["masks"]), prior_rows=len(history),
                          byte_flips=n, wrong_destinations=wrong, conflicting_roles=len(item["constraints"]),
                          single_role_rejections=len(item["constraints"]))
        elif a in (0x3f46c20, 0x477aa10):
            check(missed == [27, 62] and baseline["non_relocation_difference_offsets"] == [23, 58],
                  "retain both negative peers")
        else:
            check(a in PEERS and not missed and result["raw_equal"], "other held-out placement")
        print("primary" if primary else "test", hex(a), item["profile"], result["raw_equal_bytes"], "/", n,
              "fields", len(fields)-len(missed), "/", len(fields), "misses", missed, sha(placed))
        results.append(record)
    check(totals["raw_equal"] == totals["bytes"] == 626 and totals["old_raw"] == 509
          and totals["old_masks"] == 120 and totals["addresses"] == totals["fields"] == 35
          and totals["old_field_controls"] == 30 and totals["exact"] == 5, "primary results")
    check(held["windows"] == 6 and held["exact"] == 4 and held["addresses"] == 35
          and held["fields"] == 39 and held["bytes"] == 645 and held["raw_equal"] == 629,
          "held-out successes and failures")
    print("PASS primary", json.dumps(totals, sort_keys=True))
    print("PASS held-out incl. two negatives", json.dumps(held, sort_keys=True))
    report = dict(target_sha256=NODE, work_item=HERE.name, prior_base=BASE, previous_sha256=PREVIOUS,
                  inputs_sha256=sha((HERE/"inputs.sha256").read_bytes()), prediction_sha256=FROZEN,
                  placed_sha256=sha(output), summary=totals, holdouts=held, records=results)
    return bytes(output), report


def replacements(output, report, previous, path):
    windows = []
    for r in report["records"]:
        if not r["primary"]:
            continue
        old = previous[r["start"]]
        src = dict(path=PREFIX+"placed.bin", encoding="binary", offset=r["source_offset"],
                   length=r["size"], body_sha256=r["source_sha256"])
        basis = ("Complete Rust ET_REL section and node #115 FDE. Eleven bodies redacted. "
                 "Compiler ErrorVTable, front method, boxed cleanup and constructor select the displacements.")
        if r["profile"] == "io":
            basis += " Address-taking I/O form. The independent gold ICF control also reproduces the 209-byte helper."
        if r["profile"] == "rocks":
            basis += " RocksDB-compatible Debug layout and error methods. Crate TypeIds differ."
        kind = {"string": "String message", "io": "std::io::Error", "short": "String message with Once diagnostic",
                "rocks": "RocksDB-compatible Error"}[r["profile"]]
        label = f"anyhow object_drop for {kind} ({old['start']:#x})"
        row = dict(old, label=label, prior_candidate=old, source=src, evidence=PREFIX+"comparison.json",
                   boundary_basis=basis, source_kind="Rust ET_REL linked with disjoint table and method witnesses")
        del row["relocations"]
        windows.append(row)
    hashes = {PREFIX+name: sha((HERE/name).read_bytes()) for name in
              ("previous.json", "prediction.json", "rocks.json", "inputs.sha256", "linked.json")}
    hashes[PREFIX+"placed.bin"] = sha(output)
    hashes[PREFIX+"comparison.json"] = sha(encode(report))
    path.write_text(json.dumps(dict(windows=windows, data_windows=[], evidence_sha256=hashes), indent=2)+"\n")
    print("PASS five proposed replacements", sha(path.read_bytes()))


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--historical", action="store_true", help="verify previous rows against git show")
    ap.add_argument("--propose", type=Path)
    ap.add_argument("--export", type=Path, help="write regenerated outputs to scratch")
    args = ap.parse_args()
    print("Linux x86-64 node #115", NODE)
    plan = blind()
    check(sha(encode(plan)) == FROZEN and encode(plan) == (HERE/"prediction.json").read_bytes(),
          "pre-reveal prediction digest")
    previous = pins(args.historical)
    output, report = reveal(plan, previous)
    for name, raw_data in (("placed.bin", output), ("comparison.json", encode(report))):
        if args.export:
            (args.export/name).write_bytes(raw_data)
        else:
            check((HERE/name).read_bytes() == raw_data, "replay "+name)
        print(name, sha(raw_data))
    from linked42 import check_payload
    supplement = json.loads((HERE/"linked.json").read_bytes())
    check(supplement["comparisons"] == check_payload(supplement), "same-build I/O control")
    if args.propose:
        replacements(output, report, previous, args.propose)


if __name__ == "__main__":
    main()

