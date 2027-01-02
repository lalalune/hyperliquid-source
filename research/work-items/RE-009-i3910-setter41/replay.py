"""Compare the duplicate cleanup ordering hypothesis on node #115. No execution."""
from copy import deepcopy
import argparse
import gc
from pathlib import Path
import struct

import capstone as cs

import collect
from collect import CL, HERE, WI, check, encode, field, load, raw, sha, u
from hide import B, CONTROL, SHA, START
from place import function, predict
from survey import survey
from capture import frame
from byte_progress import compare
import verify as previous

PACKET = WI/"RE-009-i3910-setter41"


def pins(name):
    return {path: digest for digest, path in
            (row.split("  ") for row in (HERE/name).read_text().splitlines())}


def rejected(good, measured):
    check(good == measured and good[:-1] != measured and good+b"\0" != measured, "wrong extent")
    for j in range(len(good)):
        test = bytearray(good)
        test[j] ^= 1
        check(test != measured, "single-bit mutation")
    return len(good)


def cases(t, plan, model):
    rows = []
    for label, group in plan["cases"].items():
        f = function(model, label, "clone")
        for a, row in group["cases"].items():
            actual, = {a+k+4+struct.unpack("<i", t.body(a+k, 4))[0] for k in group["offsets"]}
            check(actual in row["choices"], "iterator group rejected by actual clone")
            if row["selected"] is not None:
                check(row["selected"] == actual, "ordering disagreement")
                check(frame(t.frame(a)) == f["unwind"], "source frame")
            picked = row["selected"]
            rows.append(dict(label=label, start=a, basis=row["basis"], actual=actual, prediction=picked,
                             earliest_agrees=actual == row["choices"][0]))
            if a in CONTROL or a in START.values():
                print(label, hex(a), "predicted", hex(picked), "measured", hex(actual), row["basis"])
    dissent = [r for r in rows if r["prediction"] is None and not r["earliest_agrees"]]
    check(len(rows) == 25 and len(dissent) == 6, "all typed cases")
    print("typed clones", len(rows), "abstain", sum(r["prediction"] is None for r in rows),
          "multi-copy earlier-rule failures", len(dissent))
    return rows


def compare_all(model, plan, bodies, prediction):
    # Only now obtain an intact target, historical records and comparison outcomes.
    for path, value in pins("INPUTS.sha256").items():
        check(sha(Path(path).read_bytes()) == value, "pin "+path)
    t = u.load_target()
    d = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    d.detail = True
    check(sha(t.data) == SHA, "target")
    old, = load(HERE/"prior.json")["windows"]
    check(old["start"] == B and old["end"] == B+1205 and old["component"] == "foundation"
          and old["dependency"] == "rust-alloc" and old["target"] == "node115", "registry scope")
    f = function(model, "set", "clone")
    helpers = dict(clone=f, drop=function(model, "set", "glue"), dying=function(model, "set", "iterator"))
    records = {}
    for key, a in START.items():
        case = plan["cases"]["set"]["cases"][a]
        row = plan["plans"][a]
        records[key] = dict(link=row["fields"], drop=hex(case["selected"]),
                            trials=[dict(drop=hex(dest), sha256=digest)
                                    for dest, digest in row["candidates"].items()])
    context = dict(records=records, imports=plan["references"], scanners=plan["scanner"])
    checked = cases(t, plan, model)
    decisions = []
    for key, a in START.items():
        row = plan["plans"][a]
        predicted = bodies[a][0]
        actual = t.body(a, len(predicted))
        check(predicted == actual and t.fdes[a]["end"] == a+len(actual), "whole FDE")
        disassembly = previous.operands(d, a, predicted, row["fields"])
        guard = previous.guards(t, d, key, context)
        controls = previous.controls(key, a, f, context, actual)
        meta = previous.frame_evidence(t, a, f)
        failed = dict(body=rejected(predicted, actual))
        check(t.body(a+1, len(predicted)) != predicted, "shifted start")
        for what, section in (("fde", ".eh_frame"), ("index", ".eh_frame_hdr"),
                              ("lsda", ".gcc_except_table")):
            addr, text = plan["unwind"][a][what]
            p = t._offset(section, addr)
            buf = bytes.fromhex(text)
            failed[what] = rejected(buf, t.data[p:p+len(buf)])
        decisions.append(dict(start=a, decoded=disassembly, guard=guard, extra=controls, frame=meta,
                              mutation_counts=failed, result=compare(predicted, actual, [])))
    helper_result = previous.check_helpers(t, dict(functions=helpers), context)
    body = bodies[B][0]
    history = previous.history(old, body, f)
    prior, masks = previous.partial_candidate(f, context)
    check(sha(prior) == old["source"]["body_sha256"] and [f["offset"] for f in masks] == [1148, 1187]
          and len(history) == 4 and history[0]["result"]["raw_equal_bytes"] == 1197, "prior row")
    rival, = [alt for alt, _ in bodies[B][1].values() if alt != body]
    wrong = compare(rival, body, masks)
    check(wrong["raw_equal_bytes"] == 1197 and wrong["relocation_qualified"], "competing placement")
    print("complete subset", hex(B), "1197 ->", len(body), "of 1205, 34 fields, wrong alternative",
          wrong["raw_difference_offsets"])
    result = dict(target_sha256=SHA, predictions_sha256=sha(prediction), placed_sha256=sha(body),
                  prior=history, records=decisions, helpers=helper_result, typed=checked, wrong=wrong,
                  survey=survey(t, d, plan["regions"]))
    files = {"predictions.json": prediction, "comparison.json": encode(result), "placed.bin": body}
    new = deepcopy(old)
    new.pop("relocations")
    new.update(prior_candidate=old, evidence=str(PACKET/"comparison.json"),
               source=dict(path=str(PACKET/"placed.bin"), encoding="binary", offset=0,
                           length=len(body), body_sha256=sha(body)),
               boundary_basis="Complete #115 FDE and independent Rust 1.95 ThinLTO object. "
                              "Both cleanup sites use the earlier destructor in a two-copy family, "
                              "as in the symbol-bearing PIE and two disjoint masked controls. "
                              "Transfer of that codegen order is an empirical assumption.")
    side = encode(dict(windows=[new], data_windows=[], prior_shard_sha256=pins("shards.sha256"),
                       evidence_sha256={str(PACKET/name): sha(v) for name, v in files.items()}))
    return files, side


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--export", type=Path)
    parser.add_argument("--proposals", type=Path)
    parser.add_argument("--objects", type=Path)
    args = parser.parse_args()
    print("static", SHA)
    model = load(HERE/"compiler.json")
    collect.verify(model)
    if args.objects:
        check(collect.collect(args.objects) == model, "fresh objects")
    first, codes = predict(model, 0xcc)
    gc.collect()
    again, bodies = predict(model, 0x90)
    check((first, codes) == (again, bodies), "prediction changed with fill")
    files, proposal = compare_all(model, first, codes, encode(first))
    for name, value in files.items():
        if args.export:
            (args.export/name).write_bytes(value)
        else:
            check((HERE/name).read_bytes() == value, "replay "+name)
        print(name, sha(value))
    if args.proposals:
        args.proposals.write_bytes(proposal)
    print("proposal", sha(proposal))


if __name__ == "__main__":
    main()
