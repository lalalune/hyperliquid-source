"""Static #115 replay. Hidden predictions and controls precede all comparisons."""
from pathlib import Path
import json
import struct
import sys

from controls import controls, reject
from predict import DIGEST, HOLD, TARGET, check, link, run, sha

HERE = Path(__file__).resolve().parent


def checked(name, actual, write):
    if isinstance(actual, bytes):
        data = actual
    else:
        data = (json.dumps(actual, indent=2)+"\n").encode()
    path = HERE/name
    if write:
        path.write_bytes(data)
    else:
        check(path.read_bytes() == data, "changed "+name)


def record(path):
    return json.loads((HERE/path).read_bytes())


def equal(a, b):
    check(a == b, "strict comparison")


def compare(objects, result, write):
    # Import the ordinary checker only after prediction. Its Image can see all fields.
    sys.path.insert(0, "research/work-items/RE-009-i3910-storage-reference-check")
    import verify
    import refs
    target = refs.Target()
    checked_rows = record("records.json")+record("message-record.json")
    for tag, ref in zip(("parse", "time", "msg"), checked_rows, strict=True):
        verify.check(target, ref)
        r, f = result["roles"][tag], ref["fields"][0]
        check(ref["body"] == r["placed"] and ref["start"] == hex(r["start"]) and
              f["to"] == r["destination"] and f["class"] == "code" and f["kind"] == 4 and
              ref["sha256"] == sha(bytes.fromhex(objects[tag]["functions"]["drop"]["raw"])) and
              f["compiled"]["sha256"] == sha(bytes.fromhex(objects[tag]["functions"]["lazy"]["raw"])) and
              ref["symbol"] == refs.plain(objects[tag]["functions"]["drop"]["symbol"]), "post-check drift")
    print("PASS unchanged storage-reference-check", verify.summary(checked_rows[:2]), "and one message control")
    frames = {}
    for item in result["frames"]:
        pc = item["pc"]
        check(target.elf.fdes[pc]["end"] == pc+16, "not a full FDE")
        for addr, data in (("hdr", "index"), ("address", "fde")):
            raw = bytes.fromhex(item[data])
            equal(target.read(item[addr], len(raw)), raw)
        frames[pc] = item
    print("PASS 3 withheld search rows (24 B), 3 FDEs (60 B); no data claim")

    # Check the previous exact-copy evidence by its stable pointers and slices.
    previous = record("previous.json")
    records, totals = [], {"wrong_choices": 0, "wrong_values": 0, "wrong_frames": 0}
    placed = b""
    source_pc = HOLD[0]
    source = target.read(source_pc, 16)
    equal(source.hex(), result["roles"]["post"]["placed"])
    for tag, prior in zip(("parse", "time"), previous, strict=True):
        r = result["roles"][tag]
        pc = r["start"]
        p = prior["relocations"]
        name, idx, key = p["pointer"]
        old = json.loads(Path(p["path"]).read_bytes())[name][idx]
        check(old["start"] == pc == prior["start"] and prior["end"] == pc+16 and
              old["twin_start"] == source_pc and old["filled_fields"] == [11] and
              old[key] == [dict(offset=11, width=4, kind=4, addend=-4)] and
              old["source"] == prior["source"] and not old.get("replaced"), "prior placement")
        before = old["source"]
        stored = Path(before["path"]).read_bytes()[before["offset"]:before["offset"]+16]
        compiler = bytes.fromhex(objects[tag]["functions"]["drop"]["raw"])
        hist = old["compiled_source"]
        original = bytes.fromhex(Path(hist["path"]).read_text(encoding="utf-8"))[hist["offset"]:hist["offset"]+16]
        equal(original, compiler)
        equal(sha(original), hist["body_sha256"])
        raw = target.read(pc, 16)
        after = bytes.fromhex(r["placed"])
        equal(after, raw)
        equal(sha(raw), prior["target_body_sha256"])
        equal(stored, raw)
        equal(sha(stored), before["body_sha256"])
        check(struct.unpack_from("<i", source, 11)[0]+source_pc-pc ==
              struct.unpack_from("<i", stored, 11)[0], "old linked-operand method")
        counts = lambda b: sum(x == y for x, y in zip(b, raw, strict=True))
        choices = {}
        for addr in r["candidates"]:
            test = link(compiler, pc, 11, int(addr, 16))
            choices[addr] = dict(raw_equal=counts(test), placed=test.hex())
            if addr != r["destination"]:
                reject(lambda: equal(test, raw), "wrong candidate")
                totals["wrong_choices"] += 1
        for pos in range(16):
            for bit in range(8):
                damaged = bytearray(after)
                damaged[pos] ^= 1 << bit
                reject(lambda: equal(damaged, raw), "one-bit mutation")
                totals["wrong_values"] += 1
        for data in ("index", "fde"):
            fr = bytes.fromhex(frames[pc][data])
            for pos in range(len(fr)):
                bad = bytearray(fr)
                bad[pos] ^= 1
                reject(lambda: equal(bad, fr), "frame mutation")
                totals["wrong_frames"] += 1
        records.append(dict(id=prior["id"], start=pc, end=pc+16, tag=tag, compiler_hex=compiler.hex(),
                            compiler_equal=counts(compiler), non_field_equal=12, mask_offset=11,
                            old_hex=stored.hex(), old_mask_bytes=4, old_raw=counts(stored),
                            source_offset=len(placed), placed_hex=after.hex(), target_hex=raw.hex(),
                            target_sha256=sha(raw), raw_after=counts(after), new_mask_bytes=0,
                            options=choices, frame=frames[pc], relocations=[]))
        print(f"{pc:#x} {tag} compiler {counts(compiler)}/16, prior {counts(stored)}/16 masked 4, "
              f"placed {counts(after)}/16 masked 0, target {raw.hex()} child {r['destination']}")
        placed += after
    reject(lambda: equal(placed[:16], placed[16:]), "swapped tail")
    check(totals == dict(wrong_choices=10, wrong_values=256, wrong_frames=56), "negative count")
    print("PASS rejects", totals, "and swapped sibling")
    checked("placed.bin", placed, write)
    checked("comparison.json", dict(target=DIGEST, records=records, controls=totals,
                                    placed_sha256=sha(placed), prediction_sha256=sha((HERE/"prediction.json").read_bytes())),
            write)


def main(write):
    print("Linux x86-64 #115", DIGEST)
    objects = record("objects.json")
    result = run(objects)
    negative = controls(objects, result["roles"])
    checked("prediction.json", result, write)
    checked("controls.json", negative, write)
    print("PASS 55/cc masks, 3 drop bodies and their index and FDE rows, 2 independent witness sets per role")
    for tag, r in result["roles"].items():
        print(f"{tag} {len(r['constructors'])} matching constructor shapes, {len(r['candidates'])} lazy bodies, "
              f"{r['start']:#x} via {r['boxed']}/{r['display']} -> {r['destination']}")
    print("PASS absent alternatives, interior pointer, type confusion, GOT substitution, wrong LazyLock callback")
    print("PASS 11 boxed/Display table pairs, no direct incoming call or jump, 26 stack-argument controls")
    compare(objects, result, write)
    print("PASS total prior and final raw 32/32 (+0), relocation bytes 8 -> 0, new windows 0")


if __name__ == "__main__":
    check(sys.argv[1:] in ([], ["--record"]), "usage: replay.py [--record]")
    main(bool(sys.argv[1:]))
