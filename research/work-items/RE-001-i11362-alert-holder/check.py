"""Bounded ownership cross-check for AlertConfig and NodeIp in node #115."""
import bisect
import csv
import gzip
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))


def check(condition, label):
    if not condition:
        raise ValueError(label)


def rows(path):
    with (gzip.open(path, "rt") if path.suffix == ".gz" else path.open()) as f:
        return list(csv.DictReader(f, delimiter="\t"))


def holds(image):
    def insn(address, hexdump):
        expected = bytes.fromhex(hexdump)
        check(image.body(address, len(expected)) == expected, hex(address))

    def edge(address, opcode):
        insn(address, opcode)
        pos = address + len(bytes.fromhex(opcode))
        return pos + 4 + struct.unpack("<i", image.body(pos, 4))[0]

    def literal(address, size):
        offset = image._offset(".rodata", address)
        return image.data[offset:offset+size]

    def descriptor(address):
        size, = struct.unpack_from("<Q", image.data, image._offset(".data.rel.ro", address)+8)
        return literal(int(image.slots[address], 16), size)

    sizes = {0x59db700: 653, 0x59db990: 653, 0x57d32a0: 598, 0x50dd140: 810,
             0x5257fc0: 270, 0x526d450: 1475, 0x59db3a0: 852, 0x47613c0: 100}
    for va, size in sizes.items():
        check(image.fdes[va]["end"] == va+size, "FDE")
    for base in (0x59db700, 0x59db990):
        insn(base+7, "4889fb")  # rbx = receiver
        insn(base+0x219, "488d7b28")  # rdi = &receiver[0x28]
        loc = edge(base+0x21d, "488d35")
        check(descriptor(loc) == b"net_utils/src/rate_limiter.rs", "reset file")
        at = image._offset(".data.rel.ro", loc)
        check(struct.unpack_from("<II", image.data, at+16) == (131, 20), "reset position")
        check(edge(base+0x224, "e8") == 0x57d32a0, "reset edge")
    insn(0x57d32b4, "4889fb")
    check(edge(0x57d335e, "e8") == 0x50dd140, "refresh reader")
    check(edge(0x50dd35e, "e8") == 0x5257fc0, "text reader")
    check(edge(0x5258005, "e8") == 0x526d450, "object reader")
    # Compare two overlapping 16-byte spans of the 27-byte key.
    key = b"bucket_limit_mult_threshold"
    insn(0x526d690, "48837c24181b752cf30f6f00")
    check(literal(edge(0x526d69c, "660f7405"), 16) == key[:16], "key start")
    insn(0x526d6a4, "f30f6f480b")
    check(literal(edge(0x526d6a9, "660f740d"), 16) == key[11:], "key end")
    insn(0x526d6b1, "660fdbc8660fd7c13dffff0000")
    check(literal(edge(0x526d8b9, "488d05"), 27) == key, "key literal")
    for va in (0x47613cc, 0x526d88c):
        slot = edge(va, "488d05" if va == 0x47613cc else "488d35")
        check(descriptor(slot) == b"struct AlertConfig with 1 element", "type")
    insn(0x50dd323, "4c89f04889da")  # result discriminator and value
    insn(0x57d3363, "a801")
    check(edge(0x57d3365, "0f84") == 0x57d3420, "success edge")
    insn(0x57d3420, "48895318")  # [tracker+0x18] = rdx
    insn(0x59db3b7, "4989fe")
    insn(0x59db565, "493b4628")
    insn(0x59db5fb, "49f7664070284939c47623")  # multiply by [receiver+0x40]
    return dict(resets=["0x59db700", "0x59db990"], holder_offset=0x28, stored_offset=0x18,
                multiplier_offset=0x40, descriptor="struct AlertConfig with 1 element")


def screen(items):
    anchors = sorted((int(x["start_va"], 16), int(x["end_va"], 16), x["owner"][10:])
                     for x in rows(items / "RE-001-node115-function-owners/owners.tsv.gz")
                     if x["rule"] == "own-location" and x["owner"].startswith("component:"))
    missing = rows(items / "RE-001-node115-identity-gate-scopes/missing.tsv")
    listed = rows(items / "RE-012-i3911-transport-binary-inventory/transport.tsv")
    check(len({a[0] for a in anchors}) == len(anchors)
          and all(a[1] > a[0] for a in anchors), "duplicate anchor")
    selected = {}

    def add(addr, size):
        check(size > 0 and addr not in selected, "duplicate NodeIp row")
        selected[addr] = size

    for x in listed:
        if x["counted"] == "yes" and "NodeIp" in x["evidence"]:
            add(int(x["start"], 16), int(x["bytes"]))
    count = len(selected)
    for x in missing:
        if x["component"] == "transport" and "NodeIp" in x["why"]:
            add(int(x["address"], 16), int(x["bytes"]))
    add(0x4773b90, 862)
    add(0x4783f20, 518)
    nearby = []
    for addr, size in sorted(selected.items()):
        idx = bisect.bisect_left(anchors, (addr,))
        if idx in (0, len(anchors)) or anchors[idx][0] == addr:
            continue
        before, after = anchors[idx-1], anchors[idx]
        gap = after[0]-before[1]-size
        if (before[2] == after[2] and before[1] <= addr
                and addr + size <= after[0] and 0 <= gap <= 20000):
            nearby.append([hex(addr), before[2], hex(before[0]), hex(after[0]), gap])
    return dict(own_location_anchors=len(anchors), counted_NodeIp=count,
                additional_NodeIp=len(selected)-count-2, brackets=nearby)


if __name__ == "__main__":
    import unwind_compare_115 as uc
    print(json.dumps(dict(sha256=uc.SHA256, alert=holds(uc.load_target()),
                          screen=screen(ROOT / "research/work-items")), indent=2))
