#!/usr/bin/env python3
"""RE-009 #3910. Predict all operands before restoring any one of these four #115 functions."""
import argparse
import json
from copy import deepcopy

import models36 as models
from inference36 import links, plan
from sealed import (HERE, SIZE, SHA, ARC, CONCAT, RECEIPTS, SYSTEMS, NAMES, Path, Four, compare,
                    require, sha, struct, witness, word)

PACKET = Path("research/work-items") / HERE.name


def encoded(obj):
    return (json.dumps(obj, indent=2, ensure_ascii=False)+"\n").encode()


def link(a, obj, targets):
    code = bytearray.fromhex(obj["body"])
    for off, sym, _, add in obj["fields"]:
        require(code[off:off+4] == bytes(4) and add == -4, "field not zero or wrong addend")
        struct.pack_into("<i", code, off, targets[sym]+add-a-off)
    return bytes(code)


def predict(fill):
    model = json.loads((HERE/"compiler.json").read_bytes())
    t = Four(model, fill)
    targets, pools = plan(t, model)
    bodies = {a: link(a, model[NAMES[a]], targets) for a in SIZE}
    print("fill", hex(fill), "outside FDEs", len(t.index), "hidden spans", len(t.spans),
          "predicted bytes", sum(map(len, bodies.values())))
    for a, b in bodies.items():
        print(hex(a), sha(b))
    return t, model, targets, pools, bodies


def rejects(predicted, expected):
    require(len(predicted) == len(expected) and predicted == expected, "raw comparison")
    for off in range(len(predicted)):
        altered = bytearray(predicted)
        altered[off] ^= 1
        require(altered != expected, "mutation accepted")
    return len(predicted)


def controls(t, pools, model, a, target, targets):
    obj = model[NAMES[a]]
    variants = {}
    rejected_pairs = 0
    if a in (RECEIPTS, SYSTEMS):
        variants[obj["fields"][0][1]] = pools[NAMES[a]+"_items"]
    if a == CONCAT:
        variants[obj["fields"][2][1]] = pools["reserve"]
        variants[obj["fields"][4][1]] = pools["accum"]
    if a == ARC:
        message, loc = [r[1] for r in obj["fields"][2:4]]
        variants[message], variants[loc] = pools["messages"], pools["futex"]
        for m in variants[message]:
            for d in variants[loc]:
                if targets[message] == m or targets[loc] == d:
                    continue
                changed = link(a, obj, {**targets, message: m, loc: d})
                require(changed != target and compare(changed, target, links(obj))["relocation_qualified"],
                        "wrong diagnostic pair")
                rejected_pairs += 1
    alternatives = []
    for sym, options in variants.items():
        require(targets[sym] in options, "selected candidate missing")
        for v in sorted(set(options)-{targets[sym]}):
            candidate = link(a, obj, {**targets, sym: v})
            result = compare(candidate, target, links(obj))
            require(result["relocation_qualified"] and not result["raw_equal"], "bad rival")
            alternatives.append([next(i for i, s, _, _ in obj["fields"] if s == sym),
                                 v, result["raw_difference_offsets"]])
    for off, _, _, _ in obj["fields"]:
        broken = bytearray(target)
        struct.pack_into("<i", broken, off, word(target, off)+1)
        require(compare(broken, target, links(obj))["relocation_qualified"] and broken != target,
                "bad field control")
    require(link(a+1, obj, targets) != target and link(a, obj, targets)[:-1] != target,
            "rebase or truncation accepted")
    return dict(competing=alternatives, paired_changes=rejected_pairs, displaced_fields=len(obj["fields"]),
                shifted=True, truncated=True)


def cfi(t, a, obj):
    meta = t.fdes[a]
    plan = t.plans[a]
    result = dict(plan)
    require([meta["fde"], meta["lsda"], meta["cie"]] ==
            [plan["fde"][0], plan["lsda"][0], plan["cie"]], "frame and LSDA pointers")
    cie = bytearray.fromhex(obj["cie"])
    common = t.read(meta["cie"], len(cie))
    slot = meta["cie"]+19+word(common, 19)
    require(witness.unwind.TARGET_NAMES[t.relative[slot]] == "rust_eh_personality", "personality")
    struct.pack_into("<i", cie, 19, slot-meta["cie"]-19)
    require(cie == common, "CIE program")
    result.update(cie_sha256=sha(common), personality=[slot, t.relative[slot]])
    for k in ("index", "fde", "lsda"):
        start, raw = plan[k]
        expected = bytes.fromhex(raw)
        rejects(expected, t.read(start, len(expected)))
    return result


def verify(t, model, targets, pools, bodies):
    t.unseal()
    for line in (HERE/"INPUTS.sha256").read_text().splitlines():
        digest, path = line.split("  ")
        require(sha(Path(path).read_bytes()) == digest, "input " + path)
    require(model == models.project(), "compiler projection differs from frozen objects")
    # Preserve the preliminary failure when the plain concat twin is used for reserve.
    reserve = model["concat"]["fields"][2][1]
    old_dest = t.proof["concat_selection"]["dissenting_reserve"]
    wrong = link(CONCAT, model["concat"], {**targets, reserve: old_dest})
    diff = compare(wrong, t.body(CONCAT), links(model["concat"]))
    require(diff["relocation_qualified"] and diff["raw_difference_offsets"] == [248, 249, 250],
            "plain peer no longer disagrees on reserve")
    t.proof["concat_selection"]["rejected_reserve"] = dict(sha256=sha(wrong), result=diff)
    print("concat reserve from other concat rejected", sha(wrong), diff["raw_difference_offsets"])
    before = json.loads((HERE/"prior.json").read_bytes())["windows"]
    require(list(SIZE) == [r["start"] for r in before], "prior membership")
    rows, choices, blob = [], [], bytearray()
    for old in before:
        a = old["start"]
        n = SIZE[a]
        require(old["target"] == "node115" and old["component"] == "foundation" and
                old["dependency"] == ("rust-alloc" if a in (CONCAT, ARC) else "rust-core") and old["end"] == a+n, "prior extent or ownership")
        original, ref = old["source"], old["relocations"]
        history = json.loads(Path(ref["path"]).read_bytes())
        for k in ref["pointer"]:
            history = history[k]
        prior = Path(original["path"]).read_bytes()[original["offset"]:][:n]
        target = t.body(a)
        obj = model[NAMES[a]]
        raw = bytes.fromhex(obj["body"])
        require(sha(prior) == original["body_sha256"] and sha(target) == old["target_body_sha256"],
                "old source or target digest")
        prev = compare(prior, target, history)
        direct = compare(raw, target, links(obj))
        placed = compare(bodies[a], target, [])
        require(prev["relocation_qualified"] and direct["relocation_qualified"] and placed["raw_equal"],
                "compiler, previous and final")
        previous = {r["offset"] for r in history}
        actual = t.external(a)
        require(previous <= set(actual) == {o for o, _, _, _ in obj["fields"]}, "all external operands")
        fields = []
        for off, sym, kind, add in obj["fields"]:
            insn, addr = actual[off]
            require(addr == targets[sym], "operand destination")
            fields.append(dict(offset=off, symbol=sym, kind=kind, addend=add, prior_open=off in previous,
                               pc=hex(insn.address), destination=hex(addr), data=bodies[a][off:off+4].hex()))
        tests = controls(t, pools, model, a, target, targets)
        tests["byte_changes"] = rejects(bodies[a], target)
        unwind = cfi(t, a, obj)
        w = deepcopy(old)
        w.pop("relocations")
        w.update(source=dict(path=str(PACKET/"placed.bin"), encoding="binary", offset=len(blob),
                             length=n, body_sha256=sha(bodies[a])),
                 source_kind="Independent Rust object with #115 placement inferred from disjoint code and data",
                 evidence=str(PACKET/"records.json"), prior_candidate=old,
                 boundary_basis=f"Complete #115 FDE and {n}-byte Rust object. "
                                f"Placed {len(fields)} fields with all four bodies, frame records, "
                                "search rows and LSDAs hidden. See packet for linkage assumptions.")
        rows.append(dict(start=a, end=a+n, id=w["id"], symbol=obj["symbol"], source_offset=len(blob),
                         source_body_sha256=sha(bodies[a]), object_sha256=sha(raw), target_sha256=sha(target),
                         prior_sha256=sha(prior), prior=prev, raw_object=direct, final=placed, fields=fields,
                         unwind=unwind, controls=tests))
        choices.append(w)
        blob.extend(bodies[a])
        print(hex(a), n, "raw compiler", direct["raw_equal_bytes"], "previous", prev["raw_equal_bytes"],
              "now", placed["raw_equal_bytes"], "fields", len(previous), "of", len(fields),
              "rivals", len(tests["competing"]), "unwind", *(len(unwind[k][1])//2
                                                             for k in ("index", "fde", "lsda")))
    totals = dict(bytes=len(blob), prior=sum(r["prior"]["raw_equal_bytes"] for r in rows),
                  prior_fields=sum(f["prior_open"] for r in rows for f in r["fields"]),
                  placed_fields=sum(len(r["fields"]) for r in rows),
                  rivals=sum(len(r["controls"]["competing"]) for r in rows),
                  changed_pairs=sum(r["controls"]["paired_changes"] for r in rows),
                  unwind_bytes=sum(len(r["unwind"][k][1])//2 for r in rows for k in ("index", "fde", "lsda")))
    require(list(totals.values())[:4] == [965, 903, 19, 31] and totals["unwind_bytes"] == 436, "totals")
    print("no masks", totals)
    result = dict(target_sha256=SHA, compiler_sha256=sha((HERE/"compiler.json").read_bytes()),
                  placed_sha256=sha(blob), totals=totals, records=rows, proof=t.proof)
    return bytes(blob), encoded(result), encoded(dict(windows=choices))


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    parser.add_argument("--export", type=Path, help="write regenerated outputs to a fresh directory")
    parser.add_argument("--proposals", type=Path, help="private file of prior-preserving candidate rows")
    args = parser.parse_args()
    print("static Linux x86-64 node #115", SHA)
    t, _, targets, _, bodies = predict(0xcc)
    first = encoded([t.proof, t.plans])
    del t
    t, model, second, pools, repeated = predict(0x90)
    require((targets, bodies, first) == (second, repeated, encoded([t.proof, t.plans])), "fill sensitive")
    blob, proof, proposals = verify(t, model, targets, pools, bodies)
    if args.export:
        args.export.mkdir(parents=True, exist_ok=True)
    for name, data in (("placed.bin", blob), ("records.json", proof)):
        if args.export:
            (args.export/name).write_bytes(data)
        else:
            require((HERE/name).read_bytes() == data, "replay " + name)
        print(name, sha(data))
    if args.proposals:
        args.proposals.write_bytes(proposals)
    print("prior-preserving rows", sha(proposals))


if __name__ == "__main__":
    main()
