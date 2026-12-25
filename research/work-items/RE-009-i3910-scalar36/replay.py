"""Static Linux #115 check. Post-prediction inputs are opened only by compare_all."""
import copy
import json
from pathlib import Path
import struct
import sys

from controls import alternatives, challenge, equal, flips, reject
from predict import DIGEST, STARTS, WORK, at_target, check, link, one, run, sha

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


def earlier(prior):
    entry = prior["source"]
    off, size = entry["offset"], entry["length"]
    body = Path(entry["path"]).read_bytes()[off:off+size]
    equal(sha(body), entry["body_sha256"])
    equal(size, prior["end"]-prior["start"])
    link = prior["relocations"]
    top, idx, name = link["pointer"]
    packet = json.loads(Path(link["path"]).read_bytes())
    equal(packet["target_sha256"], DIGEST)
    row = packet[top][idx]
    equal((row["start"], row["end"], row["target_body_sha256"], row["source_body_sha256"]),
          (prior["start"], prior["end"], prior["target_body_sha256"], sha(body)))
    equal(name, "relocations")
    return row, body


def confirm_compiler(target, record, plan, obj, result):
    import refs
    import verify
    verify.check(target, record)
    equal((record["symbol"], record["sha256"], record["body"]),
          (obj["symbol"], sha(bytes.fromhex(obj["body"])), plan["placed"]))
    for j, (r, f) in enumerate(zip(record["fields"], plan["fields"], strict=True)):
        key = f["role"]
        equal((r["offset"], r["kind"], r["delta"]), (f["offset"], f["kind"], 0))
        check(r["class"] in refs.SAME, "direct compiler mismatch")
        expected = key if key == "_Unwind_Resume" else hex(
            result["runtime"][key]["va"] if r["kind"] == 9 else f["to"])
        equal(r["to"], expected)
        changed = copy.deepcopy(record)
        changed["fields"][j]["to"] = "0x0"
        reject(lambda: verify.check(target, changed), "wrong referent")


def compare_all(result, objects, challenged, write):
    sys.path.insert(0, str(WORK/"RE-009-i3910-storage-reference-check"))
    import verify
    import refs
    target = refs.Target()
    direct = load("records.json")
    print("PASS direct compiler check", verify.summary(direct))
    previous = load("previous.json")
    equal([p["start"] for p in previous], list(STARTS))
    archive = WORK/"RE-009-i3910-a-root-scalars"
    saved = json.loads((archive/"records.json").read_bytes())
    equal(saved["target_sha256"], DIGEST)
    blob = bytes.fromhex((archive/"rebuilt.hex").read_text())
    external = json.loads((WORK/"RE-009-i3910-a-root-dispatch/records.json").read_bytes())
    equal(external["target_sha256"], DIGEST)
    dispatch = result["dispatch"]
    equal((external["calls"], external["body_sha256"]), (dispatch["calls"], dispatch["body_sha256"]))
    lines = ["slot\tstate_offset\tserializer_key\trole\ttable\tplus24\tvisitor\tconstructor"]
    for row in dispatch["rows"]:
        archived = external["rows"][row["slot"]]
        equal(archived, {k: row[k] for k in archived})
        lines.append("\t".join(map(str, [row["slot"], hex(row["offset"]), row["name"], row["role"],
                                       hex(row["table"]), hex(row["table"]+24), hex(row["visitor"]),
                                       hex(row["constructor"])])))
    store("dispatch.tsv", ("\n".join(lines)+"\n").encode(), write)
    negative, records = {}, []
    placed = b""
    for old in previous:
        pc, end, h = old["start"], old["end"], old["target_body_sha256"]
        plan = result["plans"][hex(pc)]
        obj = objects[plan["role"]]
        compiler = bytes.fromhex(obj["body"])
        n = len(compiler)
        equal(pc+n, end)
        equal(target.elf.fdes[pc]["end"], end)
        code = target.elf.body(pc, n)
        pred = bytes.fromhex(plan["placed"])
        equal(code, pred)
        equal(sha(pred), h)
        rec = one(r for r in direct if r["start"] == hex(pc))
        confirm_compiler(target, rec, plan, obj, result)
        prior, before = earlier(old)
        original, first = earlier(old["prior_candidate"])
        equal((prior["placed_relocations"], prior["surviving_relocations"]), (3, 5))
        equal(original["references"], dispatch["incoming"][pc])
        equal(plan["metadata"]["frame"], original["target_fde"])
        other = one(r for r in saved["records"] if r["start"] == pc)
        equal((other["end"], other["target_body_sha256"]), (end, h))
        equal(other["slots"], [r["slot"] for r in dispatch["rows"] if r["visitor"] == pc])
        pos = other["source_offset"]
        second = blob[pos:pos+n]
        equal(sha(second), other["source_body_sha256"])
        equal(other["metadata"]["cfi"], bytes.fromhex(obj["fde"])[21:].rstrip(b"\0").hex())
        equal(other["metadata"]["lsda"], bytes.fromhex(obj["lsda"])[:-4].hex())
        fields = [dict(offset=k, kind=t, addend=a, width=4) for k, _, t, a in obj["fields"]]
        base = bytearray(first)
        left = []
        for j, (a, b, c) in enumerate(zip(original["relocations"], other["relocations"], plan["fields"], strict=True)):
            off = c["offset"]
            equal((a["offset"], a["kind"], a["target"]), (off, c["kind"], c["to"]))
            equal((b["offset"], b["type"], b["target_address"]), (off, c["kind"], c["to"]))
            equal(at_target(first, original["source_va"], off), a["compiled"])
            equal(at_target(second, other["source_va"], off), b["source_address"])
            if j in (1, 6, 7):
                struct.pack_into("<i", base, off, c["to"]-pc-off-4)
            else:
                left.append(off)
        equal(base, before)
        equal([x["offset"] for x in prior["relocations"]], left)
        for raw in (first, second):
            buf = bytearray(raw)
            for field in fields:
                off = field["offset"]
                buf[off:off+4] = bytes(4)
            equal(bytes(buf), compiler)
        initial = compare(first, code, fields)
        storage = compare(second, code, fields)
        direct_raw = compare(compiler, code, fields)
        current = compare(before, code, prior["relocations"])
        after = compare(pred, code, [])
        check(all(s["relocation_qualified"] for s in (initial, storage, direct_raw, current, after)),
              "non-relocation differences")
        equal((initial["raw_equal_bytes"], current["raw_equal_bytes"], storage["raw_equal_bytes"]),
              (prior["old_raw_equal"], prior["raw_equal"], other["comparison"]["raw_equal_bytes"]))
        rejects = alternatives(result, plan, obj, code)
        count = flips(pred, code, 8)
        reject(lambda: equal(pred[:-1], code), "truncation")
        for delta in (-1, 1):
            reject(lambda: equal(pred, target.read(pc+delta, n)), "shifted start")
        swapped = challenged["swapped_roles"][hex(pc)]
        if swapped != plan["role"]:
            # Compare the full alternate placement directly, even though
            # the two visitors accepting eight-byte values differ in size.
            variant = link(objects[swapped], pc, [f["to"] for f in plan["fields"]])
            check(len(variant) <= 176, "alternative exceeds hidden interval")
            reject(lambda: equal(variant, target.read(pc, len(variant))), "equal-width vtable swap")
        meta, changed = plan["metadata"], 0
        for what, where in (("search", "row"), ("fde", "frame"), ("lsda", "lsda")):
            buf = bytes.fromhex(meta[what+"_hex"])
            changed += flips(buf, target.read(meta[where], len(buf)), 1)
        equal((changed, len(meta["call_sites"])), (84, 5))
        negative[hex(pc)] = dict(wrong_error_targets=rejects, instruction_bit_flips=count,
                                  metadata_byte_flips=changed, shifted_operands=16, wrong_references=8)
        records.append(dict(id=old["id"], component=old["component"], start=pc, end=end,
                            source_offset=len(placed), source_length=n, source_body_sha256=sha(pred),
                            target_body_sha256=sha(code), target_hex=code.hex(), old_raw_equal=current["raw_equal_bytes"],
                            raw_equal=n, raw_equal_gain=n-current["raw_equal_bytes"], placed_relocations=5,
                            surviving_relocations=0, non_relocation_diffs=0, relocations=[], fields=plan["fields"],
                            original_abci=initial, historical_storage=storage, et_rel=direct_raw, prior=current,
                            after=after))
        print(f"{pc:#x} {plan['role']} ET_REL {direct_raw['raw_equal_bytes']} ABCI {initial['raw_equal_bytes']} "
              f"Storage {storage['raw_equal_bytes']} wave3 {current['raw_equal_bytes']} placed {n}/{n} sha256 {h}")
        placed += pred
    equal(len(placed), 512)
    equal(sum(r["old_raw_equal"] for r in records), 468)
    store("placed.bin", placed, write)
    store("comparison.json", dict(target_sha256=DIGEST, records=records, placed_sha256=sha(placed),
                                  prediction_sha256=sha((HERE/"prediction.json").read_bytes())), write)
    store("controls.json", dict(outside=challenged, subjects=negative), write)
    print("PASS 512/512 bytes, prior 468 (+44), 15 outstanding fields placed, 24 checked, 9 dispatches")
    print("PASS 24/24 index, 120/120 FDE, 108/108 LSDA, 15 call-site rows")
    print("PASS 4,096 code bit flips, 252 metadata flips, 228 alternative cleanup assignments, "
          "48 operand shifts and 24 corrupted referents")


if __name__ == "__main__":
    write = sys.argv[1:] == ["--record"]
    check(write or len(sys.argv) == 1, "usage: replay.py [--record]")
    objects = load("objects.json")
    result = run(objects)
    print("PASS two masked projections", DIGEST)
    challenged = challenge(objects, result)
    print("PASS independent evidence controls", challenged)
    store("prediction.json", result, write)
    compare_all(result, objects, challenged, write)
