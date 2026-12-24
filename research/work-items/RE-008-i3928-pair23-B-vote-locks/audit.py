"""Check the #3928 named FDEs against the selected catalogue and staking inventory."""
from collections import Counter
import csv
import hashlib
import json
import mmap
from pathlib import Path
import re
import struct

import capstone

from compare import DIGEST, require, sha, x86

INVENTORY = Path("research/work-items/RE-008-i3928-staking-function-inventory-115/inventory.tsv")
COVERAGE = Path("research/catalogue/byte-coverage.json")
BODIES = (0x2C68BB0, 0x55F3D50, 0x3CD31A0, 0x3CD6A50, 0x3DB7F00, 0x36C8A10, 0x3C36BA0,
          0x4224B30, 0x36C93C0, 0x3C3C260, 0x422ABF0, 0x3C3D480)
LEADS = (0x49ABEB0, 0x4A16C70, 0x1C1E610, 0x4915F50, 0x4A81810, 0x4A66AB0, 0x3197450,
         0x2FC9BE0, 0x1842F80, 0x481AEE0, 0x5601E50, 0x28CD7A0, 0x538CD30, 0x5397B50)


def read_catalogue(wanted):
    # Read just the matching objects from the single-line JSON, keeping a bounded decode buffer.
    rows = {}
    decoder = json.JSONDecoder()
    with COVERAGE.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        print("coverage", hashlib.sha256(data).hexdigest())
        for match in re.finditer(rb'"start":([0-9]+),', data):
            va = int(match[1])
            if va not in wanted:
                continue
            pos = max(data.rfind(key, max(0, match.start()-16384), match.start())
                      for key in (b'{"id":', b'{"component":'))
            require(pos != -1, "record prefix")
            row, _ = decoder.raw_decode(data[pos:pos+65536].decode(errors="replace"))
            require(row["start"] == va and row["target"] == "node115" and va not in rows,
                    "unexpected or duplicate row")
            rows[va] = row
    return rows



def incoming(image, md):
    targets = set(BODIES[5:])
    slots = {a: d for a, k, d, _ in image.relocations() if k == 8 and d in targets}
    base, text = image.text_bytes()
    print("incoming caller callsite bytes slot destination (seven absent named bodies)")
    seen = Counter()
    for opcode, destinations in [(b"\xff\x15", slots), (b"\xe8", {a: a for a in targets})]:
        for hit in re.finditer(opcode, text):
            p = hit.end()
            if p + 4 > len(text):
                break
            ref = base + p + 4 + struct.unpack_from("<i", text, p)[0]
            if ref not in destinations:
                continue
            va = base + hit.start()
            try:
                start, end = image.fde(va)
            except x86.EvidenceError:
                continue
            raw = text[hit.start():p+4]
            if va + len(raw) > end:
                continue
            # A byte-pattern candidate must be a call boundary when decoded from the FDE.
            body = text[start-base:p+4]
            i = next((i for i in md.disasm_lite(body, start) if i[0] == va), None)
            if i and i[1:3] == (len(raw), "call"):
                dest = destinations[ref]
                print(hex(start), hex(va), raw.hex(), hex(ref) if ref in slots else "-", hex(dest))
                seen[dest] += 1
    require(seen == dict(zip(BODIES[5:], (6, 2, 7, 3, 6, 1, 3), strict=True)), "incoming calls")


def main():
    image = x86.load_image(expected=DIGEST)
    print("node", DIGEST, "inventory", sha(INVENTORY.read_bytes()))
    with INVENTORY.open() as stream:
        inventory = {int(r["start_va"], 16): r for r in csv.DictReader(stream, delimiter="\t")
                     if r["set"] in ("A", "B", "C", "M", "P", "T")}
    wanted = inventory.keys() | set(BODIES + LEADS)
    catalogue = read_catalogue(wanted)
    gaps, kinds, sizes, inspected = [], Counter(), Counter(), {}
    for va in sorted(wanted):
        _, end = image.exact_fde(va)
        size, offset = end-va, image.offset(va)
        body = image.blob[offset:offset+size]
        row = catalogue.get(va)
        if row:
            require(row["end"] == end and row["target_body_sha256"] == sha(body),
                    "catalogue target " + hex(va))
            status = ("extent" if row.get("status") == "unmatched-extent" else
                      "raw" if row["raw_equal"] else
                      "qualified" if row["relocation_qualified"] else "unmatched")
        else:
            status = "absent"
        if va in inventory:
            require(int(inventory[va]["end_va"], 16) == end, "inventory extent")
            kinds[status] += 1
            sizes[status] += size
            if status not in ("qualified", "raw"):
                gaps.append(va)
        inspected[va] = (size, status, body)
    print("inventory count and bytes", len(inventory), sum(sizes.values()))
    for status in sorted(kinds):
        print(status, kinds[status], sizes[status])
    print("VA bytes set status registered_component dependency raw_bytes_or_dash id")
    for va in list(BODIES + LEADS) + [a for a in gaps if a not in BODIES + LEADS]:
        size, status, _ = inspected[va]
        r = catalogue.get(va, {})
        print(hex(va), size, inventory.get(va, {}).get("set", "-"), status,
              r.get("component", "-"), r.get("dependency", "-"), r.get("raw_equal_bytes", "-"),
              r.get("id", "-"))
    # Only exact direct and RIP-indirect calls from the 12 named bodies.
    # Do not assign an owner from this scan.
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    incoming(image, md)
    slots = {addr: dest for addr, kind, dest, _ in image.relocations()
             if kind == 8 and dest in wanted}
    print("caller callsite bytes slot destination (named bodies or inventory gaps)")
    for va in BODIES:
        size, _, raw = inspected[va]
        covered = 0
        for i in md.disasm(raw, va):
            covered += i.size
            if i.mnemonic != "call":
                continue
            slot = None
            if i.bytes[:1] == b"\xe8":
                dest = i.address + 5 + struct.unpack_from("<i", i.bytes, 1)[0]
            elif i.bytes[:2] == b"\xff\x15":
                slot = i.address + 6 + struct.unpack_from("<i", i.bytes, 2)[0]
                dest = slots.get(slot)
            else:
                continue
            if dest in BODIES or dest in gaps:
                print(hex(va), hex(i.address), i.bytes.hex(), hex(slot) if slot else "-", hex(dest))
        require(covered == size, "incomplete linear decode " + hex(va))


if __name__ == "__main__":
    main()
