#!/usr/bin/env python3
"""Replay the 22 Foundation placements from the repository root."""
from argparse import ArgumentParser
from collections import Counter
import csv
import json
import os
from bisect import bisect_left
from pathlib import Path
from struct import pack_into, iter_unpack
import sys

import capstone

sys.dont_write_bytecode = True
path = Path(__file__).resolve().parent
ap = ArgumentParser(description=__doc__, allow_abbrev=False)
ap.add_argument("--root", type=Path, default=Path.cwd())
ap.add_argument("--historical", action="store_true", help="verify rows and source pins from local git")
ap.add_argument("--deps", type=Path, help="re-extract the 120 original post-LTO compiler objects")
ap.add_argument("--export", type=Path, help="write comparison outputs to another directory")
ap.add_argument("--propose", type=Path, help="write 22 replacements to a separate file")
ap.add_argument("--owners", type=Path, help="re-extract the 14 post-reveal compiler objects")
args = ap.parse_args()
os.chdir(args.root)

from inputs import HERE, NODE, ROOT, ROOTS, check, sha, compile_inputs, encode, source, reference, hidden, u
from byte_progress import compare

from predict import (Search, BASE, TYPED, APPEND, ERROR, MSG, BULK, FAMILY, SHOW,
                     SPAWN, WAIT, PAIRS, frame, references, place)
from refine import refine, no_padding, release, reference as saved_reference
from survey import survey
import provenance
import capture
import owners

STUB = BASE+"paths41/"
FIRST = "cae8ec98bd90b205ba1ed8d3a5504abf272b2869a5fff41b55222f50b74dfe9a"
PLACED = "ec16a305d905bd714182890696addb94c19fdd75ed8733ae9a4405df28e90ab4"
UNITS = "ca43e02eb2a373a6a57409c3af2f479c5de71f055f6a1b5ed4942ac927829656"
LATER = "0452893fe0dc36503be6619233424b0f1318dbd53c8fecfc4ba69633541c51a8"
REVISED = "65e58fd2f9a9d42dcd4460d97a8a2b3b2bcb24785c79b5cac18a335d9dd4429e"
FINAL = "4d35bb717084bbdf700d9c04c4a264bff52be384283253c53c08093ac337f297"
PRIOR = provenance.BASE


def reject(tag, match, fn):
    try:
        fn()
    except ValueError as exc:
        check(str(exc).startswith(match), "unexpected error "+str(exc))
        print("REJECT", tag, "-", exc)
        return
    raise ValueError("accepted "+tag)



def controls(s, plan):
    reject("read hidden body", "outside bodies only", lambda: s.body(APPEND))
    reject("read hidden operand", "outside bodies only", lambda: s.dest(MSG, 66))
    field = dict(plan["code"][hex(MSG)]["fields"][0])
    field["displacement"] += 4
    reject("wrong linker delta", "bad displacement", lambda:
           place(MSG, bytes.fromhex(s.c[MSG]["raw"]), [field]))
    current = s.units["bulk_shared"]
    symbol = current["symbol"]
    current["symbol"] = s.units["steal"]["symbol"]
    reject("bulk symbol swap", "B-tree symbols", s.bulk)
    current["symbol"] = symbol
    # Preserve a legitimate reference shape but assign its direct symbol.
    tests = json.loads((HERE/"owners.json").read_bytes())["sections"]
    tests["borrow-1"]["spawn"]["fields"][0][3] = tests["borrow-1"]["string"]["symbol"]
    reject("wrong display indirection", "shell reference symbol", lambda: saved_reference(s, tests))
    tests["ownership-3"]["pairs"]["fields"][0][3] = s.units["iter"]["symbol"]
    reject("altered element release", "model row symbol", lambda: release(s, tests))
    slot = int(plan["evidence"]["error"]["tables"][0], 16)+32
    s.rel[slot] = next(x for x in s.peers[ERROR] if x != s.rel[slot])
    del s.choices[MSG][66]
    reject("wrong 72-byte method", "nonunique front method", s.error)


def blind(compiled, fill):
    s = Search(hidden(compiled, fill), compiled)
    # Reject any remaining peer overlapping a hidden subject.
    starts = sorted(compiled)
    for a, rec in s.t.fdes.items():
        j = bisect_left(starts, rec["end"])
        if j:
            p = starts[j-1]
            check(p+compiled[p]["length"] <= a, "overlapping peer")
    bodies, plan = s.run()
    check(sha(encode(plan)) == FIRST and sha(b"".join(bodies.values())) == PLACED,
          "sealed prediction")
    print("PASS initial redacted", hex(fill), len(bodies), "functions", FIRST, PLACED)
    updated, report = refine(s, bodies, plan)
    check(sha(encode(report)) == REVISED and sha(b"".join(updated.values())) == FINAL,
          "separate refinement")
    print("PASS post-reveal redacted", hex(fill), len(report["fields"]), "functions", REVISED, FINAL)
    outside = survey(s, plan)
    if fill:
        controls(s, plan)
    return bodies, plan, updated, report, outside


def incoming(t):
    targets = set(map(hex, ROOTS))
    folder = ROOT/(BASE+"storage-integration")
    with (folder/"edges.tsv").open() as f:
        edges = [r for r in csv.DictReader(f, delimiter="\t") if r["target"] in targets]
    with (folder/"slots.tsv").open() as f:
        slots = [r for r in csv.DictReader(f, delimiter="\t") if r["target"] in targets]
    for r in edges:
        a, k = int(r["start"], 16), int(r["field"], 16)
        code = t.body(a, t.fdes[a]["end"]-a)
        ref = references(code, a)[k-a]
        check(a not in ROOTS and ref["target"] == r["address"] == r["target"] and
              ref["address"] == r["pc"] and ref["op"] == r["instruction"] and
              (r["mode"], ref["mode"], ref["op"]) in
              (("branch", "direct", "call"), ("rip", "rip", "lea")), "incoming call or LEA")
    sec = t.secs[".rela.dyn"]
    raw = t.data[sec["offset"]:sec["offset"]+sec["size"]]
    relative = {slot: val for slot, kind, val in iter_unpack("<QQq", raw) if kind == 8}
    for r in slots:
        check(r["relocation"] == "8" and r["section"] == ".text" and
              hex(relative[int(r["slot"], 16)]) == r["target"], "recorded RELATIVE slot")
    check(Counter(r["lane"] for r in edges) == Counter(storage=15, dependency=12)
          and Counter(r["instruction"] for r in edges) == Counter(call=24, lea=3)
          and len(slots) == 1 and {r["target"] for r in edges+slots} == targets,
          "ledger reach")
    print("PASS", len(edges), "incoming calls or LEAs and", len(slots), "data slots")
    return dict(edges=edges, slots=slots)



def history(old, truth, compiled):
    report = []
    z = old
    while z:
        if "start" in z:
            check(z["start"] == old["start"] and z["end"]-z["start"] == len(truth)
                  and z["target_body_sha256"] == sha(truth), "prior address and target")
        code, masks = source(z["source"], len(truth)), reference(z["relocations"])
        result = compare(code, truth, masks)
        fields = [[r["offset"], r.get("kind", r.get("type")), r["addend"]] for r in masks]
        check(all(f in compiled["fields"] for f in fields), "prior operand offsets")
        check(result["relocation_qualified"], "qualified prior")
        report.append(dict(path=z["source"]["path"], body_sha256=sha(code),
                           fields=fields, comparison=result))
        z = reference(z.get("prior_candidate", {}))
    check(code.hex() == compiled["raw"] and fields == compiled["fields"],
          "unlinked compiler bytes and operands")
    return report


def perturb(a, truth, body, planned, old_masks, counts):
    for k in range(len(body)):
        bad = bytearray(body)
        bad[k] ^= 1
        check(not compare(bad, truth, [])["relocation_qualified"], "single-byte control")
        counts["byte_flips_rejected"] += 1
    alts = []
    for f in planned:
        k = f["offset"]
        bad = bytearray(body)
        pack_into("<i", bad, k, f["displacement"]+1)
        check(not compare(bad, truth, [])["relocation_qualified"], "field shift accepted")
        counts["field_shifts_rejected"] += 1
        for substitute in f["alternatives"]:
            bad = bytearray(body)
            pack_into("<i", bad, k, int(substitute, 16)-a-k-4)
            rs = compare(bad, truth, [])
            check(not rs["relocation_qualified"], "peer substitute accepted")
            counts["substitutions_rejected"] += 1
            alts.append(dict(offset=k, alternative=substitute, raw_misses=rs["raw_difference_offsets"]))
    for f in old_masks:
        bad = bytearray(body)
        bad[f["offset"]] ^= 1
        check(compare(bad, truth, old_masks)["relocation_qualified"] and
              not compare(bad, truth, [])["relocation_qualified"], "old/new field control")
        counts["prior_mask_controls"] += 1
    return alts


def check_file(name, expected):
    if args.export:
        args.export.mkdir(exist_ok=True, parents=True)
        (args.export/name).write_bytes(expected)
    else:
        check((HERE/name).read_bytes() == expected, "stored "+name)
    print("EXPORT" if args.export else "PASS", name, sha(expected))


def measure(compiled, first, plan, bodies, revision):
    image = u.load_target()
    previous = json.loads((HERE/"previous.json").read_bytes())
    check([r["row"]["start"] for r in previous] == list(compiled), "ordered prior scope")
    ledger = incoming(image)
    records, output, counts = [], bytearray(), Counter()
    for job in previous:
        old = job["row"]
        a = old["start"]
        body = bodies[a]
        entry = plan["code"][hex(a)]
        fields = revision["fields"].get(hex(a), entry["fields"])
        n = len(body)
        check(image.fdes[a]["end"] == old["end"] == a+n, "complete root FDE")
        truth = image.body(a, n)
        chain = history(old, truth, compiled[a])
        obs = references(truth, a)
        check(body == truth and sha(first[a]) == entry["proposed"] and
              {k: r["target"] for k, r in obs.items()} ==
              {f["offset"]: f["destination"] for f in fields}, "placed text and references")
        check(all(obs[f["offset"]]["mode"] == ("direct" if f["kind"] == 4 else "rip")
                  for f in fields), "instruction roles")
        edits = []
        for x, y in zip(entry["fields"], fields, strict=True):
            k = x["offset"]
            if x["destination"] != y["destination"]:
                check(y["destination"] == obs[k]["target"], "revised operand")
                edits.append(dict(offset=k, initial=x["destination"], revised=y["destination"]))
        check([z["offset"] for z in edits] == {SPAWN: [18], WAIT: [18], PAIRS: [49, 145]}.get(a, []),
              "only recorded post-reveal changes")
        unwind = frame(image, a)
        padding = a in (BULK, FAMILY)
        peer = entry["peer_frame"]
        check((unwind != peer) == padding and no_padding(unwind) == no_padding(peer),
              "frame including typed padding distinction")
        if padding:
            check(peer["cfa"] == unwind["cfa"]+"00000000", "exact extra four CFA nops")
        typed = a in TYPED or a in (SPAWN, WAIT, PAIRS)
        prior_result = chain[0]["comparison"]
        initial = compare(first[a], truth, [])
        rejected = perturb(a, truth, body, fields, reference(old["relocations"]), counts)
        f = image.frame(a)
        bio = dict(fde=hex(f["fde"]), cie_va=hex(f["cie_va"]), lsda_va=hex(f["lsda_va"])
                   if f["lsda_va"] else None, exact_compiler_model=typed,
                   extra_object_padding=4 if padding else 0, **unwind)
        records.append(dict(id=old["id"], component=old["component"], dependency=old.get("dependency"),
                            owner_shard=job["shard"], start=a, end=a+n, length=n,
                            source_offset=len(output), source_body_sha256=sha(body),
                            target_body_sha256=sha(truth), compiler_sha256=entry["compiled"],
                            predecessors=chain, observed=list(obs.values()), frame=bio,
                            first=initial, revisions=edits, relocations=[],
                            placed=compare(body, truth, []), rejected=rejected))
        output.extend(body)
        counts.update(windows=1, exact_functions=1, compared_bytes=n, raw_equal_bytes=n,
                      first_exact_functions=int(first[a] == truth), first_equal_bytes=initial["raw_equal_bytes"],
                      first_fields=len(obs)-len(edits), changed_fields=len(edits),
                      unlinked_equal_bytes=chain[-1]["comparison"]["raw_equal_bytes"],
                      old_equal_bytes=prior_result["raw_equal_bytes"],
                      old_mask_bytes=prior_result["relocation_bytes"], masked_bytes=0,
                      fields=len(obs), assigned=len(obs), frames=1, direct_models=int(typed),
                      lsda=int(bool(f["lsda"])), lsda_bytes=len(f["lsda"] or b""),
                      extra_padding=int(padding), historical_rows=len(chain))
        print("PASS", hex(a), n, "bytes", len(obs), "fields", "prior", prior_result["raw_equal_bytes"],
              "first", initial["raw_equal_bytes"], "adjustments", edits,
              "final", n, "CFI+LSDA", "padding" if padding else "exact", sha(body))
    print("PASS", json.dumps(counts, sort_keys=True))
    check(counts == Counter(windows=22, exact_functions=22, compared_bytes=5933, raw_equal_bytes=5933,
                            first_exact_functions=19, first_equal_bytes=5919, first_fields=161, changed_fields=4,
                            unlinked_equal_bytes=5312, old_equal_bytes=5616, old_mask_bytes=352, masked_bytes=0,
                            fields=165, assigned=165, frames=22, direct_models=9, lsda=19, lsda_bytes=470,
                            extra_padding=2, historical_rows=35, byte_flips_rejected=5933,
                            field_shifts_rejected=165, prior_mask_controls=88, substitutions_rejected=484),
          "count drift")
    report = dict(work_item="RE-009-i3910-paths41", target_sha256=NODE, prior_base=PRIOR,
                  provenance_sha256=sha((HERE/"provenance.json").read_bytes()),
                  previous_sha256=sha((HERE/"previous.json").read_bytes()),
                  summary=dict(counts), records=records, incoming=ledger, placed_sha256=sha(output),
                  prediction_sha256=FIRST, refinement_sha256=REVISED, first_bodies_sha256=PLACED,
                  compiler_sha256=sha(encode(compiled)), objects_sha256=UNITS, owners_sha256=LATER)
    check_file("placed.bin", bytes(output))
    check_file("comparison.json", encode(report))
    return previous, report


def propose(previous, result):
    windows = []
    for job, record in zip(previous, result["records"], strict=True):
        old = job["row"]
        check(old["id"] == record["id"] and old["target"] == "node115" and
              old["component"] == record["component"] == "foundation" and
              old.get("dependency") == record["dependency"], "prior owner")
        source = dict(path=STUB+"placed.bin", encoding="binary", offset=record["source_offset"],
                      length=record["length"], body_sha256=record["source_body_sha256"])
        basis = "Complete compiler section and #115 FDE with all 22 bodies withheld. "
        basis += {SPAWN: "Post-reveal correction from the calling convention and shared reference formatter.",
                  WAIT: "Post-reveal correction from the calling convention and shared reference formatter.",
                  PAIRS: "Post-reveal correction from Vec and projection guard. Map iterator differs.",
                  BULK: "Complementary bulk builder and nearest iterator. Element type ambiguous.",
                  }.get(old["start"], "Disjoint caller, data and peer placements.")
        row = dict(old, source=source, evidence=STUB+"comparison.json", prior_candidate=old,
                   source_kind="Rust compiler section linked using disjoint code and data",
                   boundary_basis=basis)
        del row["relocations"]
        windows.append(row)
    directory = args.export or HERE
    pins = {STUB+p: sha((directory/p).read_bytes()) for p in ("placed.bin", "comparison.json")}
    for p in ("prediction.json", "inputs.json", "objects.json", "previous.json", "provenance.json",
              "owners.json", "refinement.json"):
        pins[STUB+p] = sha((HERE/p).read_bytes())
    proposal = dict(windows=windows, data_windows=[], evidence_sha256=pins)
    args.propose.write_text(json.dumps(proposal, indent=2)+"\n")
    print("PASS unchanged identifiers and owners", len(windows), sha(args.propose.read_bytes()))


def main():
    print("node #115", NODE, "Python", sys.version.split()[0], "Capstone", capstone.__version__)
    compiled = compile_inputs()
    check(sha((HERE/"objects.json").read_bytes()) == UNITS and
          sha((HERE/"owners.json").read_bytes()) == LATER, "object extraction digests")
    if args.deps:
        check(sha(encode(capture.extract(args.deps))) == UNITS, "initial objects")
        print("PASS 120 original post-ThinLTO compiler objects and 29 sections", UNITS)
    if args.owners:
        check(sha(encode(owners.extract(args.owners))) == LATER, "owner objects")
        print("PASS 14 post-reveal post-ThinLTO compiler objects and 26 sections", LATER)
    first = blind(compiled, 0)
    check(first == blind(compiled, 0xcc), "redaction sensitivity")
    check(encode(first[1]) == (HERE/"prediction.json").read_bytes(), "pre-reveal plan")
    check(encode(first[3]) == (HERE/"refinement.json").read_bytes(), "post-reveal plan")
    provenance.verify(args.historical)
    check_file("survey.json", encode(first[4]))
    previous, result = measure(compiled, *first[:4])
    if args.propose:
        propose(previous, result)


if __name__ == "__main__":
    main()
