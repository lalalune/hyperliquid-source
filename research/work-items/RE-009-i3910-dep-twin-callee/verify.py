#!/usr/bin/env python3
"""Recompute code and unwind predictions before opening the measured records."""
import argparse
from bisect import bisect_left
from copy import deepcopy
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import capstone
import unwind_compare_115 as u
from unwind_compare_115 import require
from export import encode
from placement import (LEFT, RIGHT, TWIN, Visible, bind, collector, digest, predict, unique,
                       unused, unwind_plt)

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def frame(f):
    r = dict(f["frame"])
    for key in ("cfa", "cie", "lsda"):
        if r[key] is not None:
            r[key] = bytes.fromhex(r[key])
    if r["types"] is not None:
        r["types"] = tuple(r["types"])
        r["sites"] = list(map(tuple, r["sites"]))
        r["filters"] = {int(k): tuple(v) for k, v in r["filters"].items()}
    return r


def render(image, view, start, obj):
    """Place FDE, table and index entry using other owners only."""
    left, right = image.fdes[LEFT], image.fdes[RIGHT]
    require(start == (view.ends[LEFT] + 15) & ~15, "aligned collector start")
    require(start + obj["range"] <= RIGHT < start + obj["range"] + 16, "aligned successor")
    require(left["cie"] == right["cie"], "CIE continuity")
    cie = left["cie"]
    require(obj["personality"] == "rust_eh_personality", "personality")
    slot = unique((k for k, v in image.slots.items() if v == obj["personality"]), "personality slot")
    shared = bytearray(obj["cie"])
    _, off = u.blank_personality(shared, "zPLR")
    struct.pack_into("<i", shared, off, slot - cie - off)
    require(shared == image._record_bytes(cie), "shared CIE")
    fde = left["fde"] + len(image._record_bytes(left["fde"]))
    cfa = bytearray(obj["cfa"])
    require(fde + 16 + len(cfa) == right["fde"], "FDE adjacency, including terminal nops")
    require(obj["types"] == () and cfa[:5] == bytes([4, 0, 0, 0, 0]), "cleanup-only LSDA")
    table = obj["lsda"]
    lsda = (left["lsda"] + len(image.frame(LEFT)["lsda"]) + 3) & ~3
    require(lsda + ((len(table) + 3) & ~3) == right["lsda"], "adjacent exception records")
    struct.pack_into("<i", cfa, 1, lsda - fde - 17)
    record = struct.pack("<IIiI", 12 + len(cfa), fde + 4 - cie, start - fde - 8, obj["range"]) + cfa
    hdr = image.secs[".eh_frame_hdr"]
    require(image.data[hdr["offset"]:hdr["offset"] + 4] == bytes([1, 27, 3, 59]), "index encoding")
    base = hdr["address"]
    index = bisect_left(view.order, start)
    require(view.order[index - 1:index + 1] == [LEFT, RIGHT], "index adjacency")
    header = struct.pack("<ii", start - base, fde - base)
    return [(".eh_frame_hdr", base + 12 + 8 * index, header),
            (".eh_frame", fde, record), (".gcc_except_table", lsda, table)]


def mismatch(a, b):
    require(len(a) == len(b), "comparison length")
    return [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]


def negatives(compiler, refs, start, target, observed, facts):
    failed = {}

    def alternative(name, addr, index):
        bad = refs.copy()
        bad[index] = addr
        offsets = mismatch(bind(compiler["collector"], start, bad), target)
        require(len(offsets) > 0, name)
        failed[name] = dict(address=addr, differences=offsets)

    alternative("sibling_formatter", facts["sibling_operands"][1], 1)
    alternative("sibling_cleanup", facts["sibling_operands"][7], 7)
    alternative("nearest_formatter", min(facts["formatters"], key=lambda a: abs(a - start)), 1)
    wrong = compiler["control"]
    changes = mismatch(bind(wrong, start, refs), target)
    unwind = u.differences(frame(wrong), observed)
    require(len(changes) > 0 and unwind == ["cfa", "lsda"], "equal-length counterexample")
    failed["equal_size_chain"] = dict(differences=changes, unwind=unwind)

    def rejects(name, check):
        try:
            check()
        except ValueError as exc:
            failed[name] = str(exc)
            return
        raise ValueError(f"{name} should fail")

    damaged = deepcopy(compiler["collector"])
    damaged["fields"][1][2] = 0
    rejects("wrong_addend", lambda: bind(damaged, start, refs))
    damaged = deepcopy(compiler["collector"])
    damaged["fields"].pop()
    rejects("missing_field", lambda: bind(damaged, start, refs))
    for key in ("formatters", "directory_vectors"):
        group = facts[key]
        witnesses = {a: facts["inbound"][hex(a)] for a in group}
        other = min((a for a in group if witnesses[a]), key=lambda a: len(witnesses[a]))
        witnesses[other] = []
        rejects("ambiguous_" + key, lambda: unused(group, witnesses))
    return failed


def disassembly(start, placed, fields):
    """Decode the complete prediction, including both landing pads."""
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = []
    pos = start
    roles = {f["offset"]: f for f in fields}
    for pc, size, op, operands in decoder.disasm_lite(placed, start):
        require(pc == pos, "disassembly gap")
        pos += size
        label = ""
        row = roles.pop(pos - start - 4, None)
        if row:
            label = f"  # +{row['offset']:#x} {row['operand']:#x} -> {row['resolved']}"
        out.append(f"{pc:#x} +{pc-start:03x}  {op:7s} {operands}{label}".rstrip())
    require(not roles and pos == start + len(placed), "coverage of predicted instructions")
    return ("\n".join(out) + "\n").encode()


def replay(image, compiler):
    start = collector(image)
    require(start == 0x23702C0, "unexpected call destination")
    require(u.SHA256 == TARGET, "target identity")
    # Omit the collector and the following alignment bytes. Code placement
    # gets neither the complete Image nor any bytes of the missing records.
    view = Visible(image, start, RIGHT - start)
    require(start not in view.ends, "holdout")
    refs, facts = predict(view, compiler, start, unwind_plt(image))
    function = compiler["collector"]
    raw = bytes.fromhex(function["raw"])
    placed = bind(function, start, refs)
    obj = frame(function)
    require(len(placed) == obj["range"] == 273, "compiler extent")
    pieces = render(image, view, start, obj)

    # Open the measured body, FDE and associated data for comparison now.
    require(image.fdes[start]["end"] == start + len(raw), "target FDE extent")
    measured = image.body(start, len(raw))
    require(placed == measured, "unmasked placed code")
    observed = image.frame(start)
    require(not u.differences(obj, observed) and obj["sites"] == observed["sites"]
            and obj["filters"] == observed["filters"], "unwind comparison")
    require((pieces[1][1], pieces[2][1]) == (observed["fde"], observed["lsda_va"]), "unwind addresses")
    for key, addr in (("from_iter", TWIN), ("display", refs[1]), ("drop", refs[7])):
        require(not u.differences(frame(compiler[key]), image.frame(addr)), f"{key} unwind cross-check")
    data, windows = bytearray(), []
    for section, addr, blob in pieces:
        pos = image._offset(section, addr)
        actual = image.data[pos:pos + len(blob)]
        require(blob == actual, f"{section} raw comparison")
        windows.append(dict(section=section, address=addr, size=len(blob), source_offset=len(data),
                            body_sha256=digest(blob), target_body_sha256=digest(actual)))
        data.extend(blob)
    checks = negatives(compiler, refs, start, measured, observed, facts)
    differences = mismatch(raw, measured)
    fields = [dict(offset=off, kind=k, addend=add, symbol=sym, operand=addr,
                   resolved=image.slots[addr] if k == 9 else hex(addr))
              for (off, k, add, sym), addr in zip(function["fields"], refs, strict=True)]
    report = dict(target_sha256=TARGET, start=start, end=start + len(placed), compiler_sha256=digest(raw),
                  target_body_sha256=digest(measured), placed_sha256=digest(placed),
                  raw_differences=differences, raw_equal=len(raw) - len(differences),
                  placed_equal=len(placed), fields=fields, witnesses=facts,
                  unwind_left=LEFT, unwind_right=RIGHT, shared_cie=observed["cie_va"],
                  data_windows=windows, rejected=checks)
    return {"records.json": encode(report), "placed.bin": placed, "unwind.bin": bytes(data),
            "disassembly.txt": disassembly(start, placed, fields)}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--save", type=Path, help="write into a new directory instead of checking saved results")
    args = parser.parse_args()
    result = replay(u.load_target(), json.loads((HERE / "compiler.json").read_bytes()))
    if args.save:
        args.save.mkdir()
    for name, blob in result.items():
        if args.save:
            (args.save / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, f"{name} drift")
    r = json.loads(result["records.json"])
    print("static Linux node #115", r["target_sha256"])
    print(f"{r['start']:#x}..{r['end']:#x} raw {r['raw_equal']}/273, "
          f"{len(r['fields'])} placed fields, unmasked {r['placed_equal']}/273")
    print("predicted code SHA-256", r["placed_sha256"])
    for w in r["data_windows"]:
        print(f"{w['section']} {w['address']:#x} {w['size']} bytes exact")
    print("rejected", ", ".join(r["rejected"]))


if __name__ == "__main__":
    main()
