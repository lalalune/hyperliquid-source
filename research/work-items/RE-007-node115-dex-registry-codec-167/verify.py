#!/usr/bin/env python3
"""Reproduce and check the three optional `ss` MessagePack field writers.

verify.py                         replay saved bodies and corruption controls
verify.py --rebuild OBJDIR        also require fresh positive and negative objects
verify.py --write OBJDIR          maintainer step: regenerate bodies and census
verify.py --register              register the saved, verified windows
"""
import argparse
import hashlib
import importlib.util
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
spec = importlib.util.spec_from_file_location("census", ROOT / "research/work-items/RE-008-alt-state-decoders/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE = HERE

CALL_OFFSETS = [44, 102, 157]
CALL_ROLES = ["write key ss", "serialize Some(Hip3StarState)", "grow Vec<u8> for nil"]
POSITIVE_TYPE = "core::option::Option<alt_state_decode::encode::Hip3StarState>"
PLAIN_TYPE = "core::option::Option<alloc::collections::vec_deque::VecDeque<(u64, u64)>>"


def target_plan():
    return {row["start"]: row for row in json.loads((HERE / "plan.json").read_text())["targets"]}


def is_positive(name):
    return "Compound<alloc::vec::Vec<u8>" in name and "SerializeStructVariant>::serialize_field::<" + POSITIVE_TYPE + ">" in name


def negative_kind(name):
    if "SerializeStructVariant>::serialize_field::<" not in name:
        return None
    if "Compound<alloc::vec::Vec<u8>" in name and PLAIN_TYPE in name:
        return "plain_vecdeque_owned"
    if "Compound<&mut alloc::vec::Vec<u8>" in name and POSITIVE_TYPE in name:
        return "l1map_borrowed_writer"
    if "Compound<&mut rmp_serde::encode::FallibleWriter" in name and POSITIVE_TYPE in name:
        return "l1map_fallible_writer"
    return None


def functions(objdir):
    rows = []
    for path in census.objects(objdir, "alt_state_decode"):
        obj = census.Obj(path)
        rows.extend((path, obj, fn) for fn in obj.funcs)
    names = dict(zip([fn[0] for _, _, fn in rows], census.demangle([fn[0] for _, _, fn in rows])))
    return [(path, obj, fn, names[fn[0]]) for path, obj, fn in rows]


def choose(rows):
    """Prefer compact configuration; its body is identical to named configuration."""
    return sorted(rows, key=lambda row: ("StructMapConfig" in row[3], row[3], str(row[0])))[0]


def target_calls(t, start, relocations):
    out = []
    for index, off in enumerate(CALL_OFFSETS):
        dest = start + off + 4 + struct.unpack("<i", t.read(start + off, 4))[0]
        out.append({"offset": off, "target": dest, "role": CALL_ROLES[index]})
    assert [row["offset"] for row in relocations] == CALL_OFFSETS
    return out


def matches(t, obj, fn, start):
    if len(fn[1]) != 167:
        return False
    result = census.byte_progress.compare(fn[1], t.read(start, 167), census.rows_for(fn))
    return result["relocation_qualified"] and not census.operand_check(t, obj, fn, start)[1]


def negative_records(t, rows):
    out = []
    for kind in ["plain_vecdeque_owned", "l1map_borrowed_writer", "l1map_fallible_writer"]:
        candidates = [row for row in rows if negative_kind(row[3]) == kind]
        assert candidates, "missing negative source variant " + kind
        path, obj, fn, name = choose(candidates)
        matched = [hex(a) for a in target_plan() if matches(t, obj, fn, a)]
        assert not matched, (kind, matched)
        out.append({"kind": kind, "symbol": name, "length": len(fn[1]),
                    "body_sha256": hashlib.sha256(fn[1]).hexdigest(), "matched_targets": matched})
    return out


def write(objdir):
    t = census.Target()
    rows = functions(objdir)
    bodies = {}
    windows = []
    for start, plan in sorted(target_plan().items()):
        candidates = [row for row in rows if is_positive(row[3]) and matches(t, row[1], row[2], start)]
        assert candidates, "no positive reconstruction for " + hex(start)
        path, obj, fn, name = choose(candidates)
        counts, bad, _ = census.operand_check(t, obj, fn, start)
        assert not bad and counts == {"function": 3}
        body = fn[1]
        target = t.read(start, len(body))
        result = census.byte_progress.compare(body, target, census.rows_for(fn))
        assert result["relocation_qualified"]
        body_hash = hashlib.sha256(body).hexdigest()
        if body_hash not in bodies:
            bodies[body_hash] = (sum(len(value) for value in bodies.values()), body)
        offset = bodies[body_hash][0]
        calls = target_calls(t, start, census.rows_for(fn))
        assert [row["target"] for row in calls] == plan["calls"]
        windows.append({"start": start, "end": plan["end"], "component": "dex-registry",
                        "dependency": "vendored-crates", "symbol": name[:400], "offset": offset,
                        "body_sha256": body_hash,
                        "target_body_sha256": hashlib.sha256(target).hexdigest(),
                        "raw_equal_bytes": result["raw_equal_bytes"], "operands": dict(sorted(counts.items())),
                        "relocations": [{k: v for k, v in row.items() if k != "symbol"} for row in census.rows_for(fn)],
                        "called_from": plan["caller"], "calls": calls})
    negatives = negative_records(t, rows)
    pool = bytearray()
    for _, body in sorted(bodies.values()):
        pool.extend(body)
    doc = {"target_sha256": census.SHA, "crate": "alt_state_decode", "windows_total": len(windows),
           "bytes_total": sum(w["end"] - w["start"] for w in windows),
           "raw_equal_bytes": sum(w["raw_equal_bytes"] for w in windows),
           "unique_bodies": len(bodies),
           "normalization": "Mask exactly the three recorded four-byte PC-relative call operands; all other bytes and internal branches remain literal.",
           "negative_controls": negatives, "windows": windows}
    (HERE / "bodies.bin").write_bytes(pool)
    (HERE / "census.json").write_text(json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n")
    print("wrote", len(windows), "windows", len(pool), "unique body bytes")


def verify(objdir=None):
    t = census.Target()
    plan = target_plan()
    doc = json.loads((HERE / "census.json").read_text())
    pool = (HERE / "bodies.bin").read_bytes()
    assert doc["target_sha256"] == census.SHA
    assert doc["windows_total"] == len(doc["windows"]) == len(plan) == 3
    assert doc["bytes_total"] == 501 and doc["raw_equal_bytes"] == 474 and doc["unique_bodies"] == 1
    for w in doc["windows"]:
        start, end = w["start"], w["end"]
        assert t.fde.get(start) == end and end - start == 167
        body = pool[w["offset"]:w["offset"] + 167]
        target = t.read(start, 167)
        assert len(body) == len(target) == 167
        assert hashlib.sha256(body).hexdigest() == w["body_sha256"]
        assert hashlib.sha256(target).hexdigest() == w["target_body_sha256"]
        rows = w["relocations"]
        result = census.byte_progress.compare(body, target, rows)
        assert result["relocation_qualified"] and result["raw_equal_bytes"] == w["raw_equal_bytes"] == 158
        assert w["calls"] == target_calls(t, start, rows)
        assert [row["target"] for row in w["calls"]] == plan[start]["calls"]
        caller, off = w["called_from"].split("+")
        call = int(caller, 16) + int(off, 16)
        assert t.read(call, 1) == b"\xe8"
        assert call + 5 + struct.unpack("<i", t.read(call + 1, 4))[0] == start
        masked = {row["offset"] + i for row in rows for i in range(4)}
        for off in [0, 43, 101, 156]:
            assert off not in masked
            changed = body[:off] + bytes([body[off] ^ 1]) + body[off + 1:]
            assert not census.byte_progress.compare(changed, target, rows)["relocation_qualified"]
        for i in range(len(rows)):
            omitted = rows[:i] + rows[i + 1:]
            assert not census.byte_progress.compare(body, target, omitted)["relocation_qualified"]
    if objdir:
        fresh = functions(objdir)
        for w in doc["windows"]:
            candidates = [row for row in fresh if is_positive(row[3]) and matches(t, row[1], row[2], w["start"])
                          and hashlib.sha256(row[2][1]).hexdigest() == w["body_sha256"]]
            assert candidates, "fresh positive body missing at " + hex(w["start"])
        negatives = negative_records(t, fresh)
        assert negatives == doc["negative_controls"], "negative source controls changed"
    print("verified 3 windows 501 bytes 474 raw-equal; 12 binary and 9 relocation omissions rejected")
    if objdir:
        print("fresh positive bodies and all 3 negative source variants verified")
    return doc


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", metavar="OBJDIR")
    parser.add_argument("--rebuild", metavar="OBJDIR")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    if args.write:
        write(args.write)
    verify(args.rebuild)
    if args.register:
        census.register()
