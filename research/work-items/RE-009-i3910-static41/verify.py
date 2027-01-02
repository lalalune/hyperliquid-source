"""Compare all reciprocal edges and compiler bytes, preserve every prior owner and source."""
import argparse
from collections import Counter
from pathlib import Path
import json

from predict import HERE, SHA, check, encode, load_target, prediction, sha
from plan import place
from exterior import OFFSETS, placement_inputs, relative
from byte_progress import compare

PREFIX = Path("research/work-items/RE-009-i3910-static41")
COPIES = Path("research/work-items/RE-001-node115-exact-copy-registration/strict.json")
FREEZE = "98c1a2f833078d1fdb7cca7e084afffba822a96e550255e6fbb265a8fd6541d3"


def check_bytes(predicted, actual, reason):
    check(predicted == actual, reason)


def mutations(expected, actual, shifts):
    count = 0
    for i in range(len(expected)):
        for shift in shifts:
            raw = bytearray(expected)
            raw[i] ^= 1 << shift
            try:
                check_bytes(raw, actual, "changed byte")
            except ValueError as e:
                check(str(e) == "changed byte", "unexpected comparison error")
                count += 1
            else:
                raise ValueError("undetected corruption")
    return count


def maps(b, plan, compiled):
    linked = relative(b)
    first = {r["clone"] for r in plan["records"]}
    index = {}
    for address, (_, value) in linked.items():
        if value in first:
            check(value not in index, "two tables for the same callback")
            index[value] = address
    check(set(index) == first, "complete inverse placement")
    formula = compiled["field"]
    clone = bytes.fromhex(compiled["methods"][0]["code"])
    results, by_pc, tests = [], {}, Counter()
    for row in plan["records"]:
        pc, table = row["clone"], row["table"]
        check(index[pc] == table, "order-independent inverse")
        wire = bytes.fromhex(compiled["contents"])
        check_bytes(wire, b.data[b._offset(".data.rel.ro", table):b._offset(".data.rel.ro", table)+40],
                    "table image")
        actual = [linked[table+k][1] for k in OFFSETS]
        check(actual == row["callbacks"], "five dynamic targets")
        for n in range(5):
            altered = row["callbacks"].copy()
            altered[n] += 1
            try:
                check_bytes(altered, actual, "shifted method")
            except ValueError as e:
                check(str(e) == "shifted method", "reason")
                tests["slot_shifts"] += 1
            else:
                raise ValueError("undetected pointer shift")
        assembled = place(clone, formula, pc, index[pc])
        actual_clone = b.body(pc, len(clone))
        check(assembled == actual_clone and assembled.hex() == row["leaves"][1]["code"],
              "independent inverse link")
        alternatives = [*index.values(), plan["anchors"]["table"]]
        for t in alternatives:
            if t != table:
                check(place(clone, formula, pc, t) != actual_clone, "wrong table fits")
                tests["other_tables"] += 1
        tests["field_bits"] += mutations(assembled[22:26], actual_clone[22:26], range(8))
        for leaf in row["leaves"]:
            for key, where in (("code", "start"), ("record", "fde"), ("index", "search")):
                addr = leaf[where]
                raw = bytes.fromhex(leaf[key])
                observed = b.body(addr, len(raw)) if key == "code" else b.data[addr:addr+len(raw)]
                check_bytes(raw, observed, f"{key} at {addr:#x}")
                tests[key + "_flips"] += mutations(raw, observed, [0])
            f = b.fdes[leaf["start"]]
            check(f["fde"] == leaf["fde"] and f["end"] - leaf["start"] == len(leaf["code"])//2
                  and f["lsda"] is None, "complete unwind")
        results.append(dict(clone=pc, generated=assembled.hex(), inverse=index[pc],
                            observed_callbacks=actual, sha256=sha(assembled)))
        by_pc[pc] = assembled
    check(tests == dict(slot_shifts=275, other_tables=3025, field_bits=1760, code_flips=1870,
                        record_flips=3300, index_flips=1320), "control counts")
    return by_pc, results, tests


def comparison(b, assembled, compiled):
    baseline = json.loads((HERE / "previous.json").read_bytes())
    check(Counter(r["component"] for r in baseline) == {"foundation":31, "evm":15},
          "prior owner split")
    index = json.loads(COPIES.read_bytes())["records"]
    cases, seen, blob = [], set(), bytearray()
    for old in baseline:
        a = old["start"]
        check(a in assembled and a not in seen and old["end"] == a+30 and old["target"] == "node115"
              and old["id"] == f"node115-xcopy-{a:x}" and old["dependency"] == "vendored-crates",
              "unique previous registration")
        ref = old["relocations"]
        head, n, tail = ref["pointer"]
        check(old["evidence"] == ref["path"] == str(COPIES) and (head, tail) == ("records","relocations"),
              "previous comparison pointer")
        previous = index[n]
        check(all(old[key] == previous[key] for key in ("start", "end", "component", "dependency",
                                                       "target_body_sha256", "source")), "copy provenance")
        masks = previous["relocations"]
        check(masks == [dict(offset=22, kind=2, width=4, addend=-4, filled_in_source=True)], "old fields")
        s = old["source"]
        check(s["encoding"] == "binary" and s["length"] == 30, "old section")
        data = Path(s["path"]).read_bytes()[s["offset"]:s["offset"]+30]
        prior = compare(data, b.body(a, 30), masks)
        check(sha(data) == s["body_sha256"] and prior["relocation_qualified"]
              and prior["raw_equal_bytes"] == previous["raw_equal_bytes"]
              and data[:22]+bytes(4)+data[26:] == bytes.fromhex(compiled["methods"][0]["code"]),
              "earlier compiler fields")
        fresh = assembled[a]
        digest = sha(fresh)
        after = compare(fresh, b.body(a, 30), [])
        check(digest == old["target_body_sha256"] and after["raw_equal"] and not after["relocation_bytes"],
              "target digest and full comparison")
        cases.append(dict(start=a, end=a+30, id=old["id"], component=old["component"],
                          source_body_sha256=digest, target_body_sha256=old["target_body_sha256"],
                          source_offset=len(blob), source_length=30, before=prior, after=after))
        blob.extend(fresh)
        seen.add(a)
    check(len(seen)==46 and len(blob)==1380, "proposed extent")
    return cases, bytes(blob)


def proposal(report):
    registrations = []
    for w, r in zip(json.loads((HERE / "previous.json").read_bytes()), report["records"], strict=True):
        check(w["start"] == r["start"] and w["target_body_sha256"] == r["source_body_sha256"],
              "registered leaf")
        source = dict(path=str(PREFIX/"placed.bin"), encoding="binary", offset=r["source_offset"],
                      length=r["source_length"], body_sha256=r["source_body_sha256"])
        note = ("Whole Linux #115 FDE. The Rust Bytes static clone, the independently ordered "
                "method group and the unique reverse relocation agree at every byte.")
        entry = dict(w, label=f'Bytes static clone at {w["start"]:#x}', prior_candidate=w,
                     evidence=str(PREFIX/"comparison.json"), source=source,
                     source_kind="Rust 1.95.0 bytes 1.11.1 static_clone with its PC32 placed",
                     boundary_basis=note)
        del entry["relocations"]
        registrations.append(entry)
    files = ("placed.bin", "comparison.json", "compiler.json", "prediction.json", "previous.json")
    return dict(windows=registrations, data_windows=[],
                evidence_sha256={str(PREFIX/n): sha((HERE/n).read_bytes()) for n in files})


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False)
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--export", type=Path)
    group.add_argument("--propose", type=Path)
    args = ap.parse_args()
    compiled = json.loads((HERE / "compiler.json").read_bytes())
    b = load_target()
    print("Linux x86-64 node #115", SHA)
    plan = prediction(b)
    check(sha(encode(plan)) == FREEZE and encode(plan)==(HERE/"prediction.json").read_bytes(), "frozen solve")
    traces = placement_inputs(b, plan, compiled, 0x55)
    check(traces == placement_inputs(b, plan, compiled, 0xcc), "redaction changed address users")
    print("PASS two fills, 357 LEAs from 244 FDEs, four exterior RELATIVE references")
    assembled, linked, rejected = maps(b, plan, compiled)
    records, blob = comparison(b, assembled, compiled)
    report = dict(target_sha256=SHA, prediction_sha256=FREEZE, universe=linked, controls=dict(rejected),
                  records=records)
    print("PASS 55/55 tables, 165/165 leaf code and frame records, 275/275 slots including 110 anchors")
    print("PASS rejection controls", dict(rejected))
    print("prior, placed", sum(r["before"]["raw_equal_bytes"] for r in records), len(blob))
    for name, raw in (("exterior.tsv", traces), ("placed.bin", blob), ("comparison.json", encode(report))):
        if args.export:
            args.export.mkdir(exist_ok=True)
            with (args.export / name).open("xb") as fh:
                fh.write(raw)
        else:
            check((HERE / name).read_bytes() == raw, "changed " + name)
        print(name, sha(raw))
    if args.propose:
        with args.propose.open("xb") as f:
            f.write(encode(proposal(report)))
        print("proposal", sha(args.propose.read_bytes()))


if __name__ == "__main__":
    main()
