"""RE-009 #3910. Blind reference placement and comparison of 43 #115 dependency windows."""
import argparse
from collections import Counter
from bisect import bisect_right
import json
import struct
from unittest.mock import patch

import helpers
import joins
import place
import scope
import unwind
from scope import (FDE, GAPS, GROUP, HEADERS, HERE, SHA, SUBJECTS, hide, read, require, sha,
                   unique, word)


def blinded(inputs):
    plan = unwind.plans(inputs, read)
    regions = [(a, a+n) for a, n in SUBJECTS.items()]
    for addr, b in HEADERS.values():
        regions.append((addr, addr+len(b)))
    for t in plan.values():
        for key in ("fde", "lsda"):
            addr, b = t[key]
            regions.append((addr, addr+len(b)))
    regions.sort()
    require(len(regions) == 172 and all(a[1] <= b[0] for a, b in zip(regions, regions[1:])),
            "overlapping subjects")

    starts = [lo for lo, hi in regions]

    def guarded(a, n):
        last = bisect_right(starts, a+n-1)-1
        require(last < 0 or a >= regions[last][1], "protected access")
        return read(a, n)

    before = None
    for fill in (0xcc, 0x00):
        text = hide(fill)
        with (patch.object(scope, "read", guarded),
              patch.object(helpers, "read", guarded)):
            for lo, hi in regions:
                for start, size in [(lo-1, 2), (hi-1, 2)]:
                    try:
                        guarded(start, size)
                    except ValueError as exc:
                        require(str(exc) == "protected access", "invalid guard error")
                    else:
                        raise ValueError("subject not protected")
            require(scope.index(guarded, inputs) == (FDE, HEADERS, GAPS), "search prediction changed")
            require(unwind.plans(inputs, guarded) == plan, "exception prediction changed")
            solved = joins.solve(inputs, text)
            outputs = place.assemble(inputs, solved)
            if before is not None:
                require(before == (solved, outputs), "prediction depends on replacement bytes")
            before = solved, outputs
        del text
    return plan, solved, outputs


def shifted(b, pos):
    alt = bytearray(b)
    struct.pack_into("<i", alt, pos, word(b, pos)+1)
    return bytes(alt)


def compare(addr, raw, placed):
    actual = read(addr, len(placed))
    require(placed == actual and len(raw) == len(placed), f"placement mismatch at {addr:#x}")
    require(placed[:-1] != actual and placed != read(addr+1, len(placed)), "truncation or shifted start")
    bad = bytearray(placed)
    for i in range(len(placed)):
        bad[i] ^= 1
        require(bad != actual, "accepted flipped byte")
        bad[i] ^= 1
    return dict(size=len(actual), object_sha256=sha(raw), target_sha256=sha(actual),
                placed_sha256=sha(placed), raw_equal=sum(x == y for x, y in zip(raw, actual)),
                placed_equal=len(actual))


def cie(inputs, plan, runtime):
    addr = unique(x["cie"] for x in plan.values())
    raw = bytes.fromhex(unique(o["cie"] for o in inputs.values()))
    require(len(raw) == 32 and raw[9:14] == b"zPLR\0" and raw[18] == 0x9b
            and raw[19:23] == bytes(4) and raw[23:25] == b"\x1b\x1b", "CIE model")
    personality = runtime["rust_eh_personality"]["slot"]
    b = bytearray(raw)
    struct.pack_into("<i", b, 19, personality-addr-19)
    require(shifted(b, 19) != read(addr, len(b)), "personality mutation")
    return dict(address=addr, personality_slot=personality, **compare(addr, raw, bytes(b)))


def alternate(va, obj, result, solved):
    # Change a real sibling role to another specialization, keeping every
    # other role and all runtime assignments. Check against the whole body.
    role = {80: "block", 388: "pair_item", 411: "dying", 427: "envvec", 429: "envelope",
            430: "guard", 446: "envelope", 1056: "location"}[SUBJECTS[va]]
    assignments = solved["assignments"]
    choices = assignments[va]
    pool = {p[role] for p in assignments.values() if role in p}
    if role == "envvec":
        pool.update(solved["shapes"]["envvec"])
    other = min(pool-{choices[role]})
    b, _ = place.apply(va, obj, dict(choices, **{role: other}), solved["runtime"])
    diff = [i for i, (x, y) in enumerate(zip(result, b)) if x != y]
    require(diff and b != read(va, len(b)), "accepted alternate role "+role)
    return dict(role=role, alternative=other, mismatch_offsets=diff)


def verify(inputs):
    plan, solved, outputs = blinded(inputs)
    print("node115", SHA, "Linux x86-64 static")
    print("PASS disjoint placement under 0xcc and 0x00 text fills, 43 each of code, header, FDE and LSDA")
    print("Map clusters", [(hex(x["start"]), hex(x["end"])) for x in solved["clusters"]])
    print("Outside controls", len(solved["map_controls"]), "maps and pairs,",
          len(solved["block_controls"]["vector_controls"]), "vectors,",
          len(solved["block_controls"]["wrapper_controls"]), "blocks,",
          len(solved["diagnostics"]["clusters"]), "diagnostic pairs")
    print("Converter", hex(solved["runtime"]["converter"]["destination"]),
          "intersection of five store sets", list(map(len, solved["runtime"]["converter"]["candidate_functions"])))
    root = cie(inputs, plan, solved["runtime"])
    print("PASS CIE", hex(root["address"]), "32/32 bytes and personality slot", hex(root["personality_slot"]))
    code, frames, records = bytearray(), bytearray(), []
    counts = Counter()
    for a, n in SUBJECTS.items():
        obj = inputs[n]
        raw = bytes.fromhex(obj["body"])
        body, refs = outputs[a]
        comparison = compare(a, raw, body)
        starts, indirect = place.operands(a, body, refs)
        blocked = set()
        for r in refs:
            off = r["offset"]
            positions = set(range(off, off+4))
            require(not blocked & positions and shifted(body, off) != read(a, len(body)), "corrupt field")
            blocked |= positions
        require(all(raw[i] == body[i] for i in range(n) if i not in blocked), "changed non-reference")
        nonfields = n-len(blocked)
        counts.update(raw=comparison["raw_equal"], size=n, non_fields=nonfields,
                      fields=len(refs), indirect=len(indirect))
        frame = plan[a]
        report = {k: v for k, v in frame.items() if k not in ("fde", "lsda")}
        for key in ("fde", "lsda"):
            p, placed = frame[key]
            meta = compare(p, bytes.fromhex(obj[key]), placed)
            report[key] = dict(address=p, source_offset=len(frames), **meta)
            frames.extend(placed)
            counts[key] += len(placed)
            if key == "fde":
                for off in (4, 8, 17):
                    require(shifted(placed, off) != read(p, len(placed)), "FDE shift")
        header, entry = HEADERS[a]
        require(all(shifted(entry, p) != read(header, 8) for p in (0, 4)), "search row shift")
        report["header"] = dict(address=header, source_offset=len(frames), **compare(header, bytes(8), entry))
        frames.extend(entry)
        counts["header"] += len(entry)
        for start, length, landing, _ in report["calls"]:
            require(start+length <= n and (not landing or landing in starts), "LSDA landing pad")
        counts["sites"] += len(report["calls"])
        if frame["outside_copies"]:
            # Preserve the failed single-neighbor hypothesis as an explicit negative.
            p, b = frame["lsda"]
            missed = frame["neighbors"][3]-len(b)
            mismatches = [i for i, (x, y) in enumerate(zip(read(missed, len(b)), b)) if x != y]
            require(missed != p and mismatches, "unrejected LSDA alternative")
            report["right_neighbor_only"] = dict(prediction=missed, mismatch_offsets=mismatches)
            print(f"NEGATIVE {a:#x} next LSDA alone gives {missed:#x}, {len(mismatches)} differences, "
                  f"outside copies give {p:#x}")
        record = dict(start=a, end=a+n, source_offset=len(code), symbol=obj["symbol"],
                      non_field_equal=nonfields, fields=refs, indirect=indirect, unwind=report,
                      alternate=alternate(a, obj, body, solved), **comparison)
        records.append(record)
        code.extend(body)
        print(f"{a:#x} object {comparison['raw_equal']}/{n} fields {len(refs)} "
              f"placed {n}/{n} FDE {report['fde']['size']} LSDA {report['lsda']['size']}")
    print("PASS", len(records), "complete", dict(counts))
    print("PASS", len(code)+len(frames), "flips,", len(records)*4, "truncations and shifts,",
          counts["fields"]+5*len(records), "destination shifts and", len(records), "sibling substitutions")
    report = dict(target="node115", sha256=SHA, totals=dict(counts), records=records, cie=root, index_gaps=GAPS, evidence=solved)
    return {"placed.bin": bytes(code), "frames.bin": bytes(frames),
            "comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    objects = scope.objects()
    require(objects.keys() == GROUP.keys(), "compiler inputs")
    for name, output in verify(objects).items():
        path = HERE/name
        if args.record:
            path.write_bytes(output)
        require(path.read_bytes() == output, "stale "+name)
