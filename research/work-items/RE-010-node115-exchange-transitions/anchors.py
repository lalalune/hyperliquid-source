"""Stable VA, call, and data checks alongside the live byte traces."""
import json
from hashlib import sha256
from pathlib import Path
import struct

import bole_rate115 as x
import bole_index_writer_115 as writer
from periodic import guard, distribution, check
from ending import ending
from stake import stake, cooldown
from maintenance import maintenance, oracle

HERE = Path(__file__).resolve().parent
CLOSURE = HERE.parent / "RE-010-node115-exchange-closure/records.json"


def anchors(image, target):
    def raw(at, size):
        i = image.offset(at)
        return image.blob[i:i + size]

    inventory = json.loads(CLOSURE.read_text())
    check(inventory["target_binary"]["sha256"] == target, "inventory target")
    extents = []
    for record in inventory["exchange_location_fdes"] + inventory["exchange_business_fdes"]:
        start, end = int(record["start"], 16), int(record["end"], 16)
        check(image.exact_fde(start) == (start, end) and end - start == record["size"], "FDE")
        extents.append((start, end))
    extents.sort()
    check(len(extents) == 119 and sum(b - a for a, b in extents) == 620665, "inventory")
    check(all(b <= c for (_, b), (c, _) in zip(extents, extents[1:])), "overlap")
    scope = {"frames": len(extents), "bytes": sum(b - a for a, b in extents),
             "evidence_sha256": sha256(CLOSURE.read_bytes()).hexdigest(),
             "concatenated_sha256": sha256(b"".join(raw(a, b-a) for a, b in extents)).hexdigest()}

    sites = []
    for pc, destination, callee in (
        (0x2c5939c, 0x64e0f78, 0x162a9a0), (0x2c59407, 0x64e0aa0, 0x16290d0),
        (0x2c591b7, 0x64e0f78, 0x162a9a0), (0x2c59229, 0x64e0aa0, 0x16290d0),
        (0x2c596ff, 0x235a050, None), (0x235a070, 0x294ceb0, None),
        (0x235a168, 0x294ceb0, None), (0x294cf34, 0x2c58c70, None),
        (0x2c58ce1, 0x292deb0, None), (0x292dfb7, 0x2c59360, None),
        (0x22ecc41, 0x2c766e0, None), (0x2706626, 0x2c766e0, None),
        (0x586816e, 0x560dbb0, None), (0x5867ade, 0x560dca0, None),
        (0x2be1fca, 0x422cff0, None), (0x2be5ce0, 0x422dbb0, None),
        (0x2be608b, 0x4229fe0, None), (0x2be6443, 0x44e0810, None),
        (0x2be646a, 0x64e0f70, 0x15ed960), (0x2be64ca, 0x64e0f78, 0x162a9a0),
        (0x2be6537, 0x64e0aa0, 0x16290d0),
        (0x2bdfcb1, 0x2dc13a0, None), (0x2bdfcdc, 0x64e7898, 0x44d8590),
        (0x2bdfe9e, 0x64e78a8, 0x44770f0), (0x2c71336, 0x29a6b90, None),
        (0x2c71415, 0x2c70160, None), (0x2c71501, 0x2317810, None),
        (0x2c7196a, 0x2c70fe0, None), (0x2c719c3, 0x2bda7c0, None),
        (0x2c71c9a, 0x2c70fe0, None), (0x2c71076, 0x2c69220, None),
        (0x369ff47, 0x64dfaf8, 0x63efec0), (0x36a07ce, 0x64e4ea8, 0x4524e40),
        (0x36a088f, 0x64e4ea8, 0x4524e40),
    ):
        opcode = b"\xe8" if callee is None else b"\xff\x15"
        data = raw(pc, len(opcode) + 4)
        dest = pc + len(data) + struct.unpack("<i", data[-4:])[0]
        check(data.startswith(opcode) and dest == destination, f"call {pc:#x}")
        if callee is not None:
            check(image.relative()[dest] == callee, f"relocation at {dest:#x}")
        callee = callee or destination
        sites.append(dict(at=hex(pc), raw=data.hex(), owner=list(map(hex, image.fde(pc))),
                          destination=hex(dest), callee=list(map(hex, image.exact_fde(callee)))))
    ranges = []
    for a, b in ((0x22ec9e1, 0x22eca15), (0x22ecc09, 0x22ecc46), (0x2bdfad1, 0x2bdfb0a),
                 (0x60a4d0, 0x60a4e0), (0x2be5359, 0x2be536e), (0x2be63f3, 0x2be6417),
                 (0x2be1dd8, 0x2be1e0a), (0x2bdfcbb, 0x2bdfd0d), (0x2bdffa4, 0x2bdffac),
                 (0x2c7187e, 0x2c7193a), (0x2c71990, 0x2c71a00), (0x2c71c09, 0x2c71c1c),
                 (0x36a020e, 0x36a0237)):
        ranges.append(dict(start=hex(a), end=hex(b), file_offset=hex(image.offset(a)), raw=raw(a, b-a).hex()))
    return {"inventory": scope, "calls": sites, "slices": ranges}


def controls(image):
    def patch(at, original, new):
        check(image.blob[image.offset(at)] == original, "unexpected target byte")
        return {at: new}
    # Force an unsigned guard to use the opposite condition on the 64-bit path.
    normal = guard(x.Machine(image), 0, 1000, 1, 2**32)
    wrong = guard(x.Machine(image, patch(0x2bdfb01, 0x76, 0x77)), 0, 1000, 1, 2**32)
    check(normal != wrong, "bucket direction escaped")

    # Replace the group stride 10,000 by 10,001 in the ephemeral decoder.
    mutated = distribution(image, patch(0x2bdfcbc, 0x10, 0x11))
    difference = next((i for i, (a, b) in enumerate(zip(distribution(image), mutated))
                       if a != b), None)
    check(difference is not None, "group multiplier escaped")

    # Equality instead of inequality at the final timestamp word.
    case = next(row for row in writer.hand_cases() if row["time"][2] != row["row"]["time"][2]
                and row["time"][:2] == row["row"]["time"][:2])
    good, bad = writer.Harness(image), writer.Harness(image)
    bad.machine.patches = patch(0x36a0235, 0x75, 0x74)
    check(good.run(case) != bad.run(case), "subsecond guard escaped")

    # Address prefix 0x20 -> 0x21, and queue sentinel 0xe2 -> 0xe3.
    changes = {}
    for pc, before, after in ((0x2c718db, 0x20, 0x21), (0x2c71c12, 0xe2, 0xe3)):
        trial = ending(image, patch(pc, before, after))
        different = next((i for i, pair in enumerate(zip(ending(image), trial))
                          if pair[0] != pair[1]), None)
        check(different is not None, "end block control escaped")
        changes[hex(pc)] = different
    boundary = {}
    for suite, address, before, after in ((maintenance, 0x2be1f42, 2, 1),
                                          (oracle, 0x2be65ae, 0x76, 0x72),
                                          (cooldown, 0x2c59393, 0x80, 0x81),
                                          (stake, 0x2c5965f, 0, 1)):
        trial = suite(image, patch(address, before, after))
        first = next((i for i, pair in enumerate(zip(suite(image), trial))
                      if pair[0] != pair[1]), None)
        check(first is not None, "boundary control escaped")
        boundary[hex(address)] = first
    return {"boundary_first_differences": boundary, "wrong_bucket_branch": [normal, wrong], "stride_first_difference": difference,
            "subsecond_changed": True, "end_first_differences": changes}
