#!/usr/bin/env python3
"""Replay the 20 Foundation dependency placements from the repository root."""
from argparse import ArgumentParser
from collections import Counter
import csv
import json
import os
from pathlib import Path
from struct import pack_into, iter_unpack
import sys

import capstone

sys.dont_write_bytecode = True
path = Path(__file__).resolve().parent
ap = ArgumentParser(description=__doc__, allow_abbrev=False)
ap.add_argument("--root", type=Path, default=Path.cwd())
ap.add_argument("--historical", action="store_true", help="verify rows and source pins from local git")
ap.add_argument("--deps", type=Path, help="compare a decode-full release/deps object directory")
ap.add_argument("--export", type=Path, help="write comparison outputs to another directory")
ap.add_argument("--propose", type=Path, help="write 20 replacements to a separate file")
args = ap.parse_args()
os.chdir(args.root)

from inputs import HERE, NODE, ROOT, ROOTS, check, sha, compile_inputs, encode, source, reference, hidden, u
from byte_progress import compare
from predict import Search, BASE, ARC, TX, ITEM, OPT, MAP, VEC, FRONT, frame, references, place
import provenance
from capture import extract

STUB = BASE+"wave540/"
FIRST = "9105e26ffea35811c45f6e139acb2aef2d55b5a3cbda9b09d1e6824cbe60c4ec"
PLACED = "5e1cf66d3f7c47722181f139d8fbe7fd674a9ffcf29a82f12ce00b3856694947"
UNITS = "a83bb248c2f54f3ae3c168a8aa613fc89b190da326780984b7b97a1d543f3c94"
PRIOR = "49bd592fdcd0d9d4d4c80d981ad292c909b182c2"


def reject(tag, match, fn):
    try:
        fn()
    except ValueError as exc:
        check(str(exc).startswith(match), "unexpected error "+str(exc))
        print("REJECT", tag, "-", exc)
        return
    raise ValueError("accepted "+tag)


def controls(s, plan):
    reject("read hidden body", "outside bodies only", lambda: s.body(ARC))
    reject("read hidden operand", "outside bodies only", lambda: s.dest(TX, 30, "rip"))
    field = dict(plan["code"][hex(TX)]["fields"][0])
    field["displacement"] += 4
    reject("wrong linker delta", "bad displacement", lambda:
           place(TX, bytes.fromhex(s.c[TX]["raw"]), [field]))
    # Swap the local and shared transaction symbols in the compiler witness.
    tx_rows = s.units["transactions"]["fields"]
    tx = next(x for x in tx_rows if x[0] == 582)
    old = tx[3]
    tx[3] = next(x[3] for x in tx_rows if x[0] == 497)
    reject("CGU identity swap", "CGU1 tx_local", s.system_local)
    tx[3] = old
    # The wrong error table below refers to another 72-byte front drop.
    member = next(r for r in plan["evidence"]["error"]["small"] if r["members"][4] == hex(FRONT))
    addr = int(member["table"], 16)
    saved = s.rel[addr]
    s.rel[addr] = s.peers[FRONT][-2]
    s.choices[FRONT].clear()
    for a in [0x1696070, 0x3f46c90, 0x4230e90]:
        s.choices[a].clear()
    reject("wrong error-table sibling", "front agreement", s.error_tables)
    s.rel[addr] = saved
    # Redirect the candidate Once descriptor to a different real rodata record.
    records = plan["evidence"]["once"]
    pair = records["pairs"][records["selected"]]
    s.rel[int(pair[1], 16)] = int(pair[0], 16)
    reject("Once path replaced by message", "Once location", s.once)


def blind(compiled, fill):
    s = Search(hidden(compiled, fill), compiled)
    bodies, plan = s.run()
    check(sha(encode(plan)) == FIRST and sha(b"".join(bodies.values())) == PLACED,
          "sealed prediction")
    print("PASS redacted", hex(fill), len(bodies), "functions", FIRST, PLACED)
    if fill:
        controls(s, plan)
    return bodies, plan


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
              ref["address"] == r["pc"] and ref["op"] == r["instruction"] == "call" and
              r["mode"] == "branch" and ref["mode"] == "direct", "recorded direct call")
    sec = t.secs[".rela.dyn"]
    raw = t.data[sec["offset"]:sec["offset"]+sec["size"]]
    relative = {slot: val for slot, kind, val in iter_unpack("<QQq", raw) if kind == 8}
    for r in slots:
        check(r["relocation"] == "8" and r["section"] == ".text" and
              hex(relative[int(r["slot"], 16)]) == r["target"], "recorded RELATIVE slot")
    check(Counter(r["lane"] for r in edges) == Counter(storage=2, dependency=19)
          and len(slots) == 4 and {r["target"] for r in edges+slots} == targets,
          "ledger reach")
    print("PASS", len(edges), "incoming direct calls and", len(slots), "data slots")
    return dict(edges=edges, slots=slots)


def history(old, truth, compiled):
    report = []
    z = old
    while z:
        check(z["start"] == old["start"] and z["end"]-z["start"] == len(truth)
              and z["target_body_sha256"] == sha(truth), "prior address and target")
        code, masks = source(z["source"], len(truth)), reference(z["relocations"])
        result = compare(code, truth, masks)
        fields = [[r["offset"], r.get("kind", r.get("type")), r["addend"]] for r in masks]
        check(all(f in compiled["fields"] for f in fields), "prior operand offsets")
        if len(report) == 1:
            check(code.hex() == compiled["raw"] and fields == compiled["fields"],
                  "unlinked compiler bytes and operands")
        if len(report) < 2:
            check(result["relocation_qualified"], "qualified prior")
        else:
            check(not result["relocation_qualified"], "preserve old failed body")
        report.append(dict(path=z["source"]["path"], body_sha256=sha(code),
                           fields=fields, comparison=result))
        z = z.get("prior_candidate")
    check(len(report) == (3 if old["start"] in (ARC, VEC, 0x27839f0, 0x2ac26c0) else 2),
          "prior chain")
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


def measure(compiled, bodies, plan):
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
        n = len(body)
        check(image.fdes[a]["end"] == old["end"] == a+n, "complete root FDE")
        truth = image.body(a, n)
        chain = history(old, truth, compiled[a])
        obs = references(truth, a)
        check(body == truth and sha(body) == entry["proposed"] and
              {k: r["target"] for k, r in obs.items()} ==
              {f["offset"]: f["destination"] for f in entry["fields"]}, "placed text and references")
        check(all(obs[f["offset"]]["mode"] == ("direct" if f["kind"] == 4 else "rip")
                  for f in entry["fields"]), "instruction roles")
        unwind = frame(image, a)
        check(unwind == entry["peer_frame"], "disjoint peer frame")
        typed = n in (297, 94, 279, 220)
        prior_result = chain[0]["comparison"]
        rejected = perturb(a, truth, body, entry["fields"], reference(old["relocations"]), counts)
        f = image.frame(a)
        bio = dict(fde=hex(f["fde"]), cie_va=hex(f["cie_va"]), lsda_va=hex(f["lsda_va"])
                   if f["lsda_va"] else None, typed_witness=typed, **unwind)
        records.append(dict(id=old["id"], component=old["component"], dependency=old["dependency"],
                            owner_shard=job["shard"], start=a, end=a+n, length=n,
                            source_offset=len(output), source_body_sha256=sha(body),
                            target_body_sha256=sha(truth), compiler_sha256=entry["compiled"],
                            predecessors=chain, observed=list(obs.values()), frame=bio,
                            relocations=[], placed=compare(body, truth, []), rejected=rejected))
        output.extend(body)
        counts.update(windows=1, exact_functions=1, compared_bytes=n, raw_equal_bytes=n,
                      old_equal_bytes=prior_result["raw_equal_bytes"],
                      old_mask_bytes=prior_result["relocation_bytes"], masked_bytes=0,
                      fields=len(obs), assigned=len(obs), peer_frames=1, compiler_frames=int(typed),
                      older_rejected=len(chain)-2)
        print("PASS", hex(a), n, "bytes", len(obs), "fields", prior_result["raw_equal_bytes"],
              "=>", n, "CFI+LSDA", "peer+typed" if typed else "peer", sha(body))
    check(counts == Counter(windows=20, exact_functions=20, compared_bytes=4630, raw_equal_bytes=4630,
                            old_equal_bytes=4470, old_mask_bytes=172, masked_bytes=0, fields=130,
                            assigned=130, peer_frames=20, compiler_frames=13, older_rejected=4,
                            byte_flips_rejected=4630, field_shifts_rejected=130,
                            prior_mask_controls=43, substitutions_rejected=140), "count drift")
    print("PASS", json.dumps(counts, sort_keys=True))
    report = dict(work_item="RE-009-i3910-wave540", target_sha256=NODE, prior_base=PRIOR,
                  provenance_sha256=sha((HERE/"provenance.json").read_bytes()),
                  previous_sha256=sha((HERE/"previous.json").read_bytes()),
                  summary=dict(counts), records=records, incoming=ledger, placed_sha256=sha(output),
                  prediction_sha256=FIRST, compiler_sha256=sha(encode(compiled)), objects_sha256=UNITS)
    check_file("placed.bin", bytes(output))
    check_file("comparison.json", encode(report))
    return previous, report


def propose(previous, result):
    windows = []
    for job, record in zip(previous, result["records"], strict=True):
        old = job["row"]
        check(old["id"] == record["id"] and old["target"] == "node115" and
              old["component"] == record["component"] == "foundation" and
              old["dependency"] == record["dependency"], "prior owner")
        source = dict(path=STUB+"placed.bin", encoding="binary", offset=record["source_offset"],
                      length=record["length"], body_sha256=record["source_body_sha256"])
        basis = "Complete compiler section and #115 FDE. All 20 functions withheld. "
        basis += {ARC: "ArcInner path with local Once diagnostics.",
                  ITEM: "SystemTxWire path with the local CGU and adjacent receipt pair.",
                  }.get(old["start"], "Disjoint caller, data and peer placements.")
        row = dict(old, source=source, evidence=STUB+"comparison.json", prior_candidate=old,
                   source_kind="Rust compiler section linked using disjoint code and data",
                   boundary_basis=basis)
        del row["relocations"]
        windows.append(row)
    directory = args.export or HERE
    pins = {STUB+p: sha((directory/p).read_bytes()) for p in ("placed.bin", "comparison.json")}
    for p in ("prediction.json", "inputs.json", "objects.json", "previous.json", "provenance.json"):
        pins[STUB+p] = sha((HERE/p).read_bytes())
    proposal = dict(windows=windows, data_windows=[], evidence_sha256=pins)
    args.propose.write_text(json.dumps(proposal, indent=2)+"\n")
    print("PASS unchanged identifiers and owners", len(windows), sha(args.propose.read_bytes()))


def main():
    print("node #115", NODE, "Python", sys.version.split()[0], "Capstone", capstone.__version__)
    compiled = compile_inputs()
    check(sha((HERE/"objects.json").read_bytes()) == UNITS, "CGU1 digest")
    if args.deps:
        check(sha(encode(extract(args.deps))) == UNITS, "decode-full extraction")
        print("PASS five post-ThinLTO compiler objects and thirteen sections", UNITS)
    first = blind(compiled, 0)
    check(first == blind(compiled, 0xcc), "redaction sensitivity")
    check(encode(first[1]) == (HERE/"prediction.json").read_bytes(), "pre-reveal plan")
    provenance.verify(args.historical)
    previous, result = measure(compiled, *first)
    if args.propose:
        propose(previous, result)


if __name__ == "__main__":
    main()
