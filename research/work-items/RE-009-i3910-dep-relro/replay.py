#!/usr/bin/env python3
"""Verify the pinned ELF statically. Do not load its code."""
import argparse
from copy import copy, deepcopy
import json
from pathlib import Path
import struct
import sys

from capture import HERE, WORK, capture, digest, encode, sources

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PREDICTION = "6b05f752e3d6bf8cb6794849a487fa04c8e2f9404410395d37cb2001c920b8db"


def redact(n, spans, fill):
    from byte_progress import require
    t = copy(n)
    data = bytearray(n.data)
    held = set()
    for a, size in spans:
        start = t.section(a)
        at = start["offset"]+a-start["address"]
        data[at:at+size] = bytes([fill])*size
        held.update(range(a, a+size))
    require(len(held) == 624, "hidden bytes")
    rela, = [s for s in t.sections if s["name"] == ".rela.dyn"]
    for pos in range(rela["offset"], rela["offset"]+rela["size"], 24):
        if struct.unpack_from("<Q", data, pos)[0] in held:
            data[pos:pos+24] = bytes([fill])*24
    t.data = bytes(data)
    t.relative = {k: v for k, v in n.relative.items() if k not in held}
    return t


def reject(action, reason):
    from byte_progress import require
    try:
        action()
    except ValueError as err:
        require(reason in str(err), f"unexpected control error {err}")
        return
    raise ValueError("accepted control "+reason)


def controls(view, lib, prediction):
    from predict import predict
    for key, reason in (("integer", "integer TypeId"), ("message", "message TypeId")):
        broken = deepcopy(lib)
        broken["types"][key]["id"] = "00"*16
        reject(lambda: predict(view, broken), reason)
        print("rejected mutated compiler input", reason)
    broken = copy(view)
    broken.relative = dict(view.relative)
    del broken.relative[prediction["plan"]["utf8"]["evidence"]["other"]+24]
    reject(lambda: predict(broken, lib), "free FromUtf8Error formatter: 2 candidates")
    print("rejected ambiguous formatter after deleting outside pointer")
    moved = deepcopy(lib)
    moved["records"]["slice"]["path"] = "!" + moved["records"]["slice"]["path"][1:]
    reject(lambda: predict(view, moved), "literal")
    print("rejected wrong Rayon path")


def evaluate(n, model, prediction):
    from byte_progress import compare_data, require
    from predict import raw
    r, = [s for s in n.sections if s["name"] == ".rela.dyn"]
    entries, dynamic = {}, {}
    for i in range(0, r["size"], 24):
        row = n.read(r["address"]+i, 24)
        slot, info, addend = struct.unpack("<QQq", row)
        require(slot not in entries, "duplicate dynamic slot")
        entries[slot] = (r["address"]+i, row)
        dynamic[slot] = (info, addend)
    windows, reference, blob = [], [], bytearray()
    shifted, flipped, masked, failures = 0, 0, 0, 0
    for key, proposal in sorted(prediction["plan"].items(), key=lambda kv: kv[1]["start"]):
        start = proposal["start"]
        data = raw(model["records"][key])
        target = n.read(start, len(data))
        fields, details = [], []
        for off, dest in sorted(proposal["slots"].items()):
            slot = start+off
            ra, record = entries[slot]
            correct = struct.pack("<QQq", slot, 8, dest)
            match = record == correct
            details.append(dict(address=ra, offset=off, predicted=correct.hex(), measured=record.hex(), equal=match))
            fields.append(dict(kind=8, width=8, offset=off, addend=dest))
            if not match:
                print("unresolved prediction", key, off, hex(dest), "actual", hex(dynamic[slot][1]))
                failures += 1
        require(set(range(start, start+len(data))) & set(entries) == {start+f["offset"] for f in fields},
                "unrecorded pointer")
        record = dict(key=key, address=start, size=len(data), section=".data.rel.ro", relocations=fields,
                      source_body_sha256=digest(data), target_body_sha256=digest(target),
                      data_equal=data == target, dynamic=details)
        if not record["data_equal"] or not all(x["equal"] for x in details):
            print("failed record", key)
            reference.append(record)
            continue
        if len(fields)*8 == len(data):
            reject(lambda: compare_data(data, target, fields, dynamic, start), "No comparable")
            record["reason"] = "entirely pointers"
            reference.append(record)
            masked += 1
        else:
            record["comparison"] = compare_data(data, target, fields, dynamic, start)
            record["source_offset"] = len(blob)
            windows.append(record)
            blob += data
        for k in range(len(fields)):
            bad = deepcopy(fields)
            bad[k]["addend"] += 1
            reject(lambda: compare_data(data, target, bad, dynamic, start), "Data relocation differs")
            shifted += 1
        for k in range(len(data)):
            bad = bytearray(data)
            bad[k] ^= 1
            require(bad != target, "one-bit mutation accepted")
            flipped += 1
    print("records", len(windows), len(blob), "bytes, comparison only", len(reference), "fully masked", masked,
          "pointer misses", failures, "shifted addends rejected", shifted, "bit flips rejected", flipped)
    summary = dict(windows=len(windows), bytes=len(blob), comparison_only=len(reference),
                   pointer_only=masked, failed_pointers=failures,
                   non_pointer_bytes=sum(x["comparison"]["non_relocation_bytes"] for x in windows),
                   registered_slots=sum(len(x["relocations"]) for x in windows),
                   shifted_addends_rejected=shifted, bitflips_rejected=flipped)
    require((len(windows), len(blob), failures, masked, shifted, flipped) == (11, 408, 0, 5, 54, 624)
            and summary["registered_slots"] == 27 and summary["non_pointer_bytes"] == 192,
            "prediction totals changed")
    report = dict(work_item="RE-009-i3910-dep-relro", target_sha256=SHA, prediction_sha256=PREDICTION,
                  compiler_sha256=digest((HERE/"compiler.json").read_bytes()), summary=summary,
                  records=windows, comparison_only=reference, source_sha256=digest(blob))
    return report, bytes(blob)


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--root", type=Path, default=HERE.parents[2])
    args.add_argument("--objects", nargs="+", type=Path)
    args.add_argument("--controls", action="store_true")
    args.add_argument("--blind", action="store_true")
    args.add_argument("--write", action="store_true")
    a = args.parse_args()
    root = a.root.resolve()
    sys.path[:0] = [str(root/"tools"), str(root/WORK/"RE-009-node115-abci-checkpoint-execution")]
    import capstone
    from byte_progress import require
    from verify import Target
    from predict import addresses, predict, raw
    n = Target()
    require(digest(n.data) == SHA, "wrong artifact")
    model = json.loads((HERE/"compiler.json").read_bytes())
    require(model["inputs"] == sources(root), "source digests")
    for folder in a.objects or []:
        require(model == capture(root, folder), "compiler drift")
    print("Linux x86-64 #115", SHA, "Python", sys.version.split()[0], "Capstone", capstone.__version__)
    print("compiler records", len(model["records"]), "functions", len(model["code"]),
          "independent re-extractions", len(a.objects or []))
    addrs, _ = addresses(n, model)
    spans = [(addr, len(raw(model["records"][key]))) for key, addr in addrs.items()]
    first = predict(redact(n, spans, 0x55), model)
    other = redact(n, spans, 0xcc)
    second = predict(other, model)
    require(first == second and digest(encode(first)) == PREDICTION, "blinded selection drifted")
    print("two masked copies agree", PREDICTION)
    if a.controls:
        controls(other, model, first)
    if a.blind:
        return
    report, blob = evaluate(n, model, first)
    for name, data in (("predictions.json", encode(first)), ("relro.bin", blob), ("comparison.json", encode(report))):
        if a.write:
            (HERE/name).write_bytes(data)
        else:
            require((HERE/name).read_bytes() == data, name+" drift")
        print(name, len(data), digest(data))


if __name__ == "__main__":
    main()
