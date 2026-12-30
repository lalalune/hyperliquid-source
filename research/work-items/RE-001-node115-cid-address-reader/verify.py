"""Re-read the address reader's unwind extent, branch operands, callers and data from #115."""
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import unwind_index
from fde_extents import eh_frame_records
from freeze_snapshot_115 import read_va, relative_relocations, rip_target

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
READER = 0x150D640
ITERATOR = 0x5C4DAB0
PREFIX = 0x9400AC
CID_ADDRESSES = {
    0x154D3FA: 0x466EAB, 0x154D4F0: 0x466EE3, 0x154D73F: 0x466F1B, 0x154D836: 0x466F51,
}
CHECKS = {
    "prefix": (0x150D667, "81ff30780000"),
    "width": (0x150D675, "4883f828"),
    "padding": (0x150D6A3, "83fe30"),
    "require_more": (0x150D7BC, "83f803747b"),
    "require_byte": (0x150D7E0, "83f8020f85fe000000"),
    "write_byte": (0x150D7E9, "4288542c1049ffc5"),
    "count": (0x150D7F1, "4983fd1475b9"),
    "require_end": (0x150D807, "837c242803752e"),
    "success_tag": (0x150D834, "c60300"),
    "error_tag": (0x150D929, "c60301"),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def relative_edge(image, links, site, opcode, slot, target):
    actual = rip_target(image, site, bytes.fromhex(opcode), len(bytes.fromhex(opcode)) + 4)
    require(actual == slot and links.get(actual) == target, f"binding at {site:#x}")
    return [hex(site), hex(actual), hex(target)]


def main():
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(hashlib.sha256(image).hexdigest() == DIGEST, "node #115 digest")
    sections, index = unwind_index(image)
    _, frames = eh_frame_records(image, sections)
    frame_map = {row["fde"]: row for row in frames}
    windows = {}
    for name, start, end in [("reader", READER, 0x150D941), ("iterator", ITERATOR, 0x5C4DE69)]:
        entry, = (row for row in index if row["start"] == start)
        frame = frame_map[entry["fde"]]
        require((frame["start"], frame["end"]) == (start, end), name)
        windows[name] = dict(start=hex(start), end=hex(end), fde=hex(frame["fde"]),
                             sha256=hashlib.sha256(read_va(image, start, end - start)).hexdigest())
    registry = json.loads((ROOT / "research/byte-windows.json").read_text())["windows"]
    vendor, = (r for r in registry if r["id"] == "node115-ovf-vendor-5c4dab0")
    require(vendor["target_body_sha256"] == windows["iterator"]["sha256"], "registered iterator")
    links = relative_relocations(image)
    callers = [relative_edge(image, links, site, "ff15", 0x64E0B88, READER)
               for site in (0x155CDC2, 0x5654942, 0x5654AB1)]
    iterator = [relative_edge(image, links, site, op, 0x64E0B90, ITERATOR)
                for site, op in ((0x150D7A2, "488b2d"), (0x150D801, "ff15"))]
    fields = {}
    for name, (site, expected) in CHECKS.items():
        actual = read_va(image, site, len(expected) // 2)
        require(actual.hex() == expected, name)
        fields[name] = [hex(site), actual.hex()]
    require(rip_target(image, 0x150D73C, b"\x66\x39\x05", 7) == PREFIX
            and read_va(image, PREFIX, 2) == b"0x", "inner prefix")
    literals = {}
    for site, va in CID_ADDRESSES.items():
        insn = read_va(image, site, 7)
        require(insn[:2] == b"\x48\x8d" and (insn[2] & 0xc7) == 5
                and rip_target(image, site, insn[:3], 7) == va, "CID address")
        text = read_va(image, va, 42).decode("ascii")
        require(text.startswith("0x") and len(bytes.fromhex(text[2:])) == 20, "CID literal")
        literals[hex(site)] = [hex(va), text, bytes.fromhex(text[2:]).hex()]
    print(json.dumps(dict(node115_sha256=DIGEST, indexed_ranges=windows, caller_edges=callers,
                          iterator_edges=iterator, fields=fields, embedded_cids=literals),
                     indent=2, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
