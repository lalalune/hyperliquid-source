#!/usr/bin/env python3
"""RE-009 #3923. Recompute two #115 static observation tables and mutation controls."""
import argparse
import hashlib
import json
from pathlib import Path

from check_catchup import APPLY, CTOR, SELECT, SHA, Poll, CASES as POLL_CASES, need, x
from check_selector import CASES as SELECTOR_CASES, Selector

HERE = Path(__file__).resolve().parent


def body(image, addr, covered):
    start, end = image.exact_fde(addr)
    rows = x.decode_range(image, start, end)
    selected = [r for r in rows if r.va in covered]
    data = image.blob[image.offset(start):image.offset(start) + end-start]
    return {
        "start": hex(start), "end": hex(end), "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data), "instructions": len(rows),
        "reached_bytes": sum(r.size for r in selected), "reached_instructions": len(selected),
    }


def rows(machine, cases, image):
    table = ["\t".join((*vars(cases[0]), "observed"))]
    observed = {}
    seen = set()
    steps = 0
    for case in cases:
        instance = machine(image, case)
        result = instance.sample()
        table.append("\t".join(map(str, (*vars(case).values(), result))))
        observed[case.name] = result
        seen.update(instance.seen)
        steps += instance.steps
    need(len(observed) == len(cases), "duplicate names")
    return "\n".join(table)+"\n", observed, seen, steps


def control(machine, cases, observed, image, name, addr, old, new):
    case, = [c for c in cases if c.name == name]
    need(image.blob[image.offset(addr)] == old, f"invalid mutation {addr:#x}")
    instance = machine(image, case, {addr: new})
    try:
        different = instance.sample()
    except x.EvidenceError as error:
        effect = "rejected " + str(error)
    else:
        need(different != observed[name], f"undetected mutation {addr:#x}")
        effect = different
    return {"case": name, "address": hex(addr), "old": hex(old), "new": hex(new), "effect": effect}


def reproduce(image):
    poll, p_results, p_seen, p_steps = rows(Poll, POLL_CASES, image)
    selector, s_results, s_seen, s_steps = rows(Selector, SELECTOR_CASES, image)
    controls = []
    for edit in [
        ("fixed-bypasses-first", 0x2D236C4, 0x82, 0x83),
        ("frozen", 0x2D236CA, 0x84, 0x85),
        ("equal-round", 0x2D236D3, 0x86, 0x82),
        ("parent", 0x2D236E5, 0x85, 0x84),
        ("low-pair", 0x2D23700, 0x85, 0x84),
        ("high-pair", 0x2D23709, 0x85, 0x84),
        ("count", 0x2D23732, 0x85, 0x84),
        ("wrong-chain", 0x2D2373F, 0x85, 0x84),
        ("early-niche", 0x2D239C4, 0x84, 0x85),
        ("plain", 0x2D23A60, 0x10, 0x08),
        ("plain", 0x2D24350, 0x10, 0x08),
        ("wrapped", 0x2BDF2EE, 0x45, 0x44),
        ("change", 0x2D24F0B, 0x95, 0x94),
        ("plain", 0x2D2764D, 0x1A, 0x1B),
    ]:
        controls.append(control(Poll, POLL_CASES, p_results, image, *edit))
    for edit in [
        ("past-fixed-two", 0x2D25661, 0x72, 0x73),
        ("past-two", 0x2D25674, 0x82, 0x83),
        ("past-fixed", 0x2D256BA, 0x82, 0x83),
        ("off-interval", 0x2D257F0, 0x85, 0x84),
        ("prune", 0x2D25C61, 0x33, 0x34),
        ("prune", 0x2D269F6, 0x33, 0x34),
        ("cleanup", 0x2D263A9, 0x02, 0x03),
        ("advance-hours", 0x2D271A9, 0x85, 0x84),
        ("advance-date", 0x2D2716A, 0x85, 0x84),
    ]:
        controls.append(control(Selector, SELECTOR_CASES, s_results, image, *edit))
    slots = {
        0x64DF508: (6, 7, "memcpy"), 0x64DF568: (6, 8, "memmove"),
        0x64DFE50: (6, 14, "pthread_detach"),
    }
    imported = {slot: (kind, symbol) for slot, kind, _, symbol in image.relocations() if slot in slots}
    for slot, (kind, symbol, expected) in slots.items():
        need(imported[slot] == (kind, symbol), f"wrong dynamic import {slot:#x}")
        syms, names = image.named[".dynsym"], image.named[".dynstr"]
        at = syms["offset"] + 24*symbol
        pos = names["offset"] + int.from_bytes(image.blob[at:at+4], "little")
        need(image.blob[pos:pos+len(expected)+1] == expected.encode() + b"\0", "wrong symbol name")
    locs = [0x642D380, 0x64510D8, 0x6451060, 0x6451078, 0x6451090, 0x64510A8, 0x64510C0,
            0x6437590, 0x6451130, 0x6451100, 0x6451118]
    all_seen = p_seen | s_seen
    entries = sorted(set(image.fde(pc)[0] for pc in all_seen))
    info = {
        "target_sha256": SHA, "poll_cases": len(p_results), "selector_cases": len(s_results),
        "poll_steps": p_steps, "selector_steps": s_steps,
        "primary_bodies": [body(image, va, all_seen) for va in (CTOR, APPLY, SELECT)],
        "interpreted_helper_entries": [hex(a) for a in entries if a not in (CTOR, APPLY, SELECT)],
        "locations": {hex(a): image.location(a, image.relative()) for a in locs},
        "mutations": controls,
    }
    return {"vectors.tsv": poll, "selector.tsv": selector, "summary.json": json.dumps(info, indent=2, sort_keys=True)+"\n"}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="regenerate the checked-in tables")
    args = parser.parse_args()
    for name, data in reproduce(x.load_image(expected=SHA)).items():
        path = HERE / name
        if args.write:
            path.write_text(data)
        else:
            need(path.read_text() == data, f"mismatch in {name}")
        print(f"{name} {hashlib.sha256(data.encode()).hexdigest()}")
    print(f"poll {len(POLL_CASES)} selector {len(SELECTOR_CASES)} byte changes 23")


if __name__ == "__main__":
    main()
