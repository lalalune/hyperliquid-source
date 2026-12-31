"""Recompute both #115 predictions before reading the measured data or any trial records."""
import copy
import json
from pathlib import Path
import sys

from controls import alternatives, challenge, equal, export, flips, historical_check, reject
from predict import DIGEST, WORK, STARTS, N, check, one, run, sha, word

HERE = Path(__file__).resolve().parent


def load(name):
    return json.loads((HERE/name).read_bytes())


def stored(name, value, write):
    if not isinstance(value, bytes):
        value = (json.dumps(value, indent=2, sort_keys=True)+"\n").encode()
    if write:
        (HERE/name).write_bytes(value)
    else:
        check(value == (HERE/name).read_bytes(), "changed "+name)


def source(row):
    s = row["source"]
    buf = Path(s["path"]).read_bytes()[s["offset"]:s["offset"]+s["length"]]
    equal(sha(buf), s["body_sha256"])
    return buf


def compare(result, objects, rows, table_flips, write):
    # Every input below this line is post-prediction evidence.
    sys.path.insert(0, str(WORK/"RE-009-i3910-storage-reference-check"))
    import verify
    import refs
    target = refs.Target()
    actual = load("records.json")
    partial = load("without-core.json")
    missing = 0
    for r in partial:
        verify.check(target, r)
        missing += sum(f["class"] not in refs.SAME for f in r["fields"])
    check(missing == 22, "omitted core control")
    print("PASS mask and identity", verify.summary(actual))
    historical_check(rows)
    print("PASS Storage integration", len(rows), "dependencies from", len(set(x[0] for x in rows)), "indexed callers")
    old = load("previous.json")
    equal([r["id"] for r in old], ["node115-xcopy-5b11010", "node115-evm-context-seq-3d85960"])
    raw = bytes.fromhex(objects["transaction"]["body"])
    equal(source(old[1]), raw)
    records, negative = [], {}
    placed = b""
    for prior in old:
        pc = prior["start"]
        code = target.elf.body(pc, N)
        plan = result["plans"][hex(pc)]
        pred = bytes.fromhex(plan["placed"])
        equal(code, pred)
        equal(sha(code), prior["target_body_sha256"])
        equal(target.elf.fdes[pc]["end"], pc+N)
        equal(len(code), N)
        r = one(row for row in actual if row["start"] == hex(pc))
        verify.check(target, r)
        equal(bytes.fromhex(r["body"]), pred)
        equal(r["sha256"], sha(raw))
        check(r["symbol"] == refs.plain(objects["transaction"]["symbol"]), "symbol drift")
        check(len(r["fields"]) == len(plan["fields"]) == 31, "field count")
        for i, (ref, edge) in enumerate(zip(r["fields"], plan["fields"], strict=True)):
            equal((ref["offset"], ref["kind"], ref["delta"]), (edge["offset"], edge["kind"], 0))
            check(ref["class"] in refs.SAME, "open reference")
            if ref["kind"] == 9:
                equal(ref["to"], hex(result["runtime"][edge["key"]]["va"]))
            elif edge["key"] == "_Unwind_Resume":
                equal(ref["to"], edge["key"])
                equal(edge["to"], result["runtime"][edge["key"]]["va"])
            else:
                equal(ref["to"], hex(edge["to"]))
            bad = copy.deepcopy(r)
            bad["fields"][i]["to"] = "0x0"
            reject(lambda: verify.check(target, bad), "wrong reference")
        ptr = prior["relocations"]
        top, idx, leaf = ptr["pointer"]
        history = json.loads(Path(ptr["path"]).read_bytes())[top][idx]
        equal(history["start"], pc)
        before = source(prior)
        mask = set()
        for field, new in zip(history[leaf], plan["fields"], strict=True):
            equal((field["offset"], field["kind"], field["width"], field["addend"]),
                  (new["offset"], new["kind"], 4, -4))
            mask.update(range(field["offset"], field["offset"]+4))
        equal(len(mask), 124)
        check(all(raw[i] == code[i] == before[i] for i in range(N) if i not in mask), "non-field change")
        if prior["id"].startswith("node115-xcopy-"):
            equal(history["compiled_source"], old[1]["source"])
            equal(history["twin_start"], STARTS[0])
            equal(history["filled_fields"], [e["offset"] for e in plan["fields"] if e["key"] in result["runtime"]])
            for off in history["filled_fields"]:
                equal(pc+word(before, off), STARTS[0]+word(target.elf.body(STARTS[0], N), off))
        else:
            failed = one(h for h in history["helpers"] if "candidate_length" in h)
            stale = bytes.fromhex(failed["candidate_hex"])
            equal((len(stale), failed["target_length"]), (175, 182))
            reject(lambda: equal(stale, bytes.fromhex(objects["7702"]["body"])), "128-byte wire layout")
        alt = alternatives(result, plan, code, raw)
        check(len(alt) == 95, "unequal alternative count")
        damaged = flips(pred, code, 8)
        reject(lambda: equal(pred[:-1], code), "truncated")
        for delta in (-1, 1):
            reject(lambda: equal(pred, target.read(pc+delta, N)), "shifted entry")
        meta, checks = plan["metadata"], 0
        for kind, k in (("search", "row"), ("fde", "frame"), ("lsda", "lsda")):
            buf = bytes.fromhex(meta[kind+"_hex"])
            checks += flips(buf, target.read(meta[k], len(buf)), 1)
        check(checks == 168 and len(meta["call_sites"]) == 14, "exception coverage")
        negative[hex(pc)] = dict(bit_flips=damaged, metadata_byte_flips=checks,
                                  rejected_referents=len(r["fields"]), alternatives=alt)
        count = lambda b: sum(x == y for x, y in zip(b, code, strict=True))
        records.append(dict(id=prior["id"], start=pc, end=pc+N, source_offset=len(placed),
                            compiler_equal=count(raw), outside_equal=N-len(mask), prior_raw=count(before),
                            old_mask_bytes=len(mask), prior_source_sha256=sha(before), raw_after=count(pred),
                            new_mask_bytes=0, target_hex=code.hex(), target_sha256=sha(code),
                            prior_field_shifts=history.get("filled_fields", []), relocations=[]))
        print(f"{pc:#x} compiler {count(raw)}/{N} outside {N-len(mask)} prior {count(before)}/{N} "
              f"placed {count(pred)}/{N} sha256 {sha(code)}")
        placed += pred
    check([r["prior_raw"] for r in records] == [696, 628], "previous score")
    reject(lambda: equal(placed[:N], placed[N:]), "crossed copies")
    stored("controls.json", dict(switch_byte_flips=table_flips, without_core_missing=missing, subjects=negative), write)
    stored("placed.bin", placed, write)
    stored("comparison.json", dict(target=DIGEST, records=records, placed_sha256=sha(placed),
                                   prediction_sha256=sha((HERE/"prediction.json").read_bytes())), write)
    print("PASS index 16/16, FDE 136/136, LSDA 184/184, 28 call-site rows, zero new data claims")
    print("PASS 11,968 bit flips, 336 metadata byte flips, 190 alternatives, 62 reference mutations and 8 switch flips")
    print("PASS prior 1324/1496 to 1496/1496 raw (+172) and 248 masked bytes to zero")


def main(write):
    print("Static Linux x86-64 #115", DIGEST)
    obj = load("objects.json")
    result = run(obj)
    stored("prediction.json", result, write)
    print("PASS 0x55 and 0xcc projections over both code, index, FDE and exception-table ranges")
    wrappers = json.loads((WORK/"RE-009-i3910-value-drops/objects.json").read_bytes())
    rows, table_flips = challenge(result, obj, wrappers)
    stored("storage.tsv", export(rows), write)
    print("PASS 13 outside users, 273 paired diagnostic LEAs and 2 disjoint 748-byte controls")
    for name, plan in result["plans"].items():
        print(name, " ".join(f"{k}={va:#x}" for k, va in plan["choices"].items()))
    compare(result, obj, rows, table_flips, write)


if __name__ == "__main__":
    check(sys.argv[1:] in ([], ["--record"]), "usage: replay.py [--record]")
    main(bool(sys.argv[1:]))
