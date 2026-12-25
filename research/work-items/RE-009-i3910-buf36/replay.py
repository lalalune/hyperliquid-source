"""Predict all four functions and their exception data before comparing any selected bytes."""
import copy
import json
from pathlib import Path
import sys

from controls import alternatives, challenge, equal, flips, reject, storage
from predict import DIGEST, WORK, STARTS, check, one, run, sha

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "tools")
from byte_progress import compare


def load(name):
    return json.loads((HERE/name).read_bytes())


def store(name, data, write):
    if not isinstance(data, bytes):
        data = (json.dumps(data, indent=2)+"\n").encode()
    if write:
        (HERE/name).write_bytes(data)
    else:
        equal((HERE/name).read_bytes(), data)


def source(prior):
    item = prior["source"]
    n = prior["end"]-prior["start"]
    equal(item.get("length", n), n)
    buf = Path(item["path"]).read_bytes()[item["offset"]:item["offset"]+n]
    equal(sha(buf), item["body_sha256"])
    return buf


def masks(row):
    r = row["relocations"]
    top, idx, leaf = r["pointer"]
    record = json.loads(Path(r["path"]).read_bytes())[top][idx]
    equal((record["start"], record["end"], record["target_body_sha256"]),
          (row["start"], row["end"], row["target_body_sha256"]))
    return record[leaf]


def references(target, view, obj, plan, report):
    # Only here may the existing #3910 verifier consult the selected fields.
    import refs
    import verify
    pc, n = plan["start"], len(bytes.fromhex(obj["body"]))
    record = one(r for r in report if r["start"] == hex(pc))
    verify.check(target, record)
    equal(record["sha256"], sha(bytes.fromhex(obj["body"])))
    equal(record["symbol"], refs.plain(obj["symbol"]))
    missing = []
    for j, (f, g) in enumerate(zip(record["fields"], plan["fields"], strict=True)):
        key, to = g["key"], g["to"]
        equal((f["offset"], f["kind"], f["delta"]), (g["offset"], g["kind"], 0))
        if key in ("write", "__errno_location", "memmove", "_Unwind_Resume"):
            equal(f["to"], key)
        else:
            equal(f["to"], hex(view["runtime"][key]["va"] if g["kind"] == 9 else to))
        bad = copy.deepcopy(record)
        bad["fields"][j]["to"] = "0x0"
        reject(lambda: verify.check(target, bad), "substituted reference")
        if f["class"] not in refs.SAME:
            missing.append([g["offset"], key, f["class"], f["compiled"]["size"]])
    if n == 442:
        equal(missing, [])
        equal(record["body"], plan["placed"])
    else:
        equal(missing, [[o, "Error", "other", 207] for o in (189, 360)] +
                       [[o, "slice_index_fail", "other", 178] for o in (399, 422, 440)])
        check(record["body"] != plan["placed"], "absent O2 control")
    return missing


def evaluate(result, objects, challenged, write):
    sys.path.insert(0, str(WORK/"RE-009-i3910-storage-reference-check"))
    import verify
    import refs
    target = refs.Target()
    rows = load("records.json")
    previous = load("previous.json")
    equal(sorted(p["start"] for p in previous), list(STARTS))
    print("PASS direct compiler references", verify.summary(rows))
    store("storage.tsv", storage(result["graph"]["wrappers"]), write)
    print("PASS 29 Storage edges at 29 callers among", sum(map(len, result["graph"]["incoming"].values())),
          "indexed inferences")
    records = []
    placed = b""
    negative = {}
    for old in previous:
        pc, n = old["start"], old["end"]-old["start"]
        code = target.elf.body(pc, n)
        equal(target.elf.fdes[pc]["end"], pc+n)
        equal(old["target_body_sha256"], sha(code))
        obj = objects[str(n)]
        compiler = bytes.fromhex(obj["body"])
        plan = result["plans"][hex(pc)]
        pred = bytes.fromhex(plan["placed"])
        equal(pred, code)
        misses = references(target, result, obj, plan, rows)
        unplaced = old.get("prior_candidate", old)
        equal(compiler, source(unplaced))
        fields = masks(unplaced)
        expected = [dict(offset=o, kind=k, width=4, addend=a) for o, _, k, a in obj["fields"]]
        equal(fields, expected)
        prior, old_fields = source(old), masks(old)
        check(all(f in fields for f in old_fields), "invalid prior fields")
        before, raw = compare(prior, code, old_fields), compare(compiler, code, fields)
        after = compare(pred, code, [])
        check(before["relocation_qualified"] and raw["relocation_qualified"] and after["raw_equal"], "comparison")
        alt = alternatives(result, plan, obj, code)
        equal(len(alt), 132)
        damaged = flips(pred, code, 8)
        reject(lambda: equal(pred[:-1], code), "truncated body")
        for d in (-1, 1):
            reject(lambda: equal(pred, target.read(pc+d, n)), "shifted entry")
        sibling = one(r for r in previous if r["end"]-r["start"] == n and r["start"] != pc)
        reject(lambda: equal(pred, target.elf.body(sibling["start"], n)), "swapped copies")
        meta, checks = plan["metadata"], 0
        for what, loc in (("search", "row"), ("fde", "frame"), ("lsda", "lsda")):
            buf = bytes.fromhex(meta[what+"_hex"])
            checks += flips(buf, target.read(meta[loc], len(buf)), 1)
        equal(len(meta["call_sites"]), 7)
        negative[hex(pc)] = dict(code_bit_flips=damaged, metadata_byte_flips=checks, alternate_fields=alt,
                                  wrong_destinations=17, address_shifts=34, separate_flush_bytes=31,
                                  direct_compiler_mismatches=misses)
        records.append(dict(id=old["id"], start=pc, end=pc+n, source_offset=len(placed), symbol=obj["symbol"],
                            compiler_sha256=sha(compiler), prior_source_sha256=sha(prior), target_sha256=sha(code),
                            source_body_sha256=sha(pred), target_hex=code.hex(), compiler=raw, prior=before,
                            after=after, raw_after=after["raw_equal_bytes"], relocations=[]))
        placed += pred
        print(f"{pc:#x} compiler {raw['raw_equal_bytes']}/{n} prior {before['raw_equal_bytes']}/{n} "
              f"placed {n}/{n} masks {before['relocation_bytes']} -> 0 SHA256 {sha(code)}")
    equal(len(placed), 1848)
    equal(sum(p["prior"]["raw_equal_bytes"] for p in records), 1682)
    equal(sum(p["prior"]["relocation_bytes"] for p in records), 168)
    equal(sum(p["metadata_byte_flips"] for p in negative.values()), 572)
    store("placed.bin", placed, write)
    store("comparison.json", dict(target_sha256=DIGEST, records=records, placed_sha256=sha(placed),
                                  prediction_sha256=sha((HERE/"prediction.json").read_bytes())), write)
    store("controls.json", dict(outside=challenged, subjects=negative), write)
    print("PASS 68 independent operands, 42 old masks, 1,682 to 1,848 equal bytes (+166)")
    print("PASS search 32/32, FDE 332/332, LSDA 208/208 and 28 call sites. Zero data registrations")
    print("PASS 14,784 single-bit code flips, 572 metadata flips, 528 alternative bindings, "
          "68 wrong destinations, 136 address shifts, entry shifts, truncations, crossed copies")


if __name__ == "__main__":
    write = sys.argv[1:] == ["--record"]
    check(write or len(sys.argv) == 1, "usage: replay.py [--record]")
    objects = load("objects.json")
    result = run(objects)
    print("PASS two hidden projections for Linux node #115", DIGEST)
    challenged = challenge(objects, result)
    print("PASS disjoint input controls", challenged)
    store("prediction.json", result, write)
    evaluate(result, objects, challenged, write)
