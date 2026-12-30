"""Check the #3920 child netting entry against two Rust compilations and peer FDEs."""
import json
import re
import struct
import sys
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

START, END = 0x273F660, 0x273FD18
ITEMS = ROOT / "research/work-items"
DEX = "RE-007-node115-child-netting-entry"
DISPATCH = "RE-010-i3924-ad23-childvault"
# Offset in the central object -> offset in both of the other layouts.
PEERS = {706: 642, 803: 739, 1601: 1469, 1616: 1484, 1632: 1500,
         1639: 1507, 1646: 1514, 1662: 1530, 1677: 1545, 1685: 1553,
         1710: 1578, 1716: 1584}
ROLES = {306: "node115-coll-w12-26dbd40", 1111: "node115-w20-sysroot-mono-2444c50",
         1186: "node115-coll-w12-245e760", 1702: "node115-coll-w12-2476150"}


def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(ok, what):
    if not ok:
        raise ValueError(what)


def digest(data):
    return sha256(data).hexdigest()


def inputs():
    dex = ITEMS / DEX
    peer = ITEMS / DISPATCH
    raw = (dex / "bodies.bin").read_bytes()
    other = bytes.fromhex((peer / "rebuilt.hex").read_text())
    model = json.loads((dex / "records.json").read_bytes())["models"][0]
    central, timed, recording = json.loads((peer / "records.json").read_bytes())["records"]
    check(central["start"] == int(model["address"], 16) == START, "central address")
    check(len(raw) == END - START and raw == other[:len(raw)], "compiler agreement")
    check(digest(raw) == model["body_sha256"] == central["source_body_sha256"], "source digest")
    def shape(fields):
        return [(f["offset"], f["kind"], f["addend"]) for f in fields]
    fields = shape(model["fields"])
    check(fields == shape(central["relocations"]) and len(fields) == 19, "field agreement")
    check((timed["start"], recording["start"]) == (0x534A630, 0x5349FF0), "peer addresses")
    for row in (timed, recording):
        layout = shape(row["relocations"])
        check(all((PEERS[o], k, a) in layout for o, k, a in fields if o in PEERS), "peer kinds")
    locations = {f["offset"]: f["object"] for f in model["fields"] if f["offset"] in (1595, 1610)}
    return raw, fields, locations


def fixed_roles(image):
    windows = {}
    for name in ("dep-rust-alloc-01.json", "dep-rust-alloc-02.json"):
        for row in json.loads((ROOT / "research/byte-windows" / name).read_bytes())["windows"]:
            if row["id"] in ROLES.values():
                windows[row["id"]] = row
    values = {}
    for offset, role in ROLES.items():
        row = windows[role]
        a, b = row["start"], row["end"]
        check(image.fdes[a]["end"] == b and digest(image.body(a, b-a)) == row["target_body_sha256"],
              "registered helper")
        values[offset] = a
    # This role is measured in the netting packet. No independent identity claim.
    ledger = ITEMS / "RE-010-node115-child-netting/records.json"
    net, = (f for f in json.loads(ledger.read_bytes())["fdes"] if f["start"] == "0x2bde720")
    a, b = int(net["start"], 16), int(net["end"], 16)
    check(image.fdes[a]["end"] == b and digest(image.body(a, b-a)) == net["sha256"], "netting")
    values[1494] = a
    return values


def location_candidates(image, info):
    def section(name):
        sec = image.secs[name]
        return sec["address"], image.data[sec["offset"]:sec["offset"] + sec["size"]]
    base, data = section(".data.rel.ro")
    ro, strings = section(".rodata")
    name = info["file"].encode()
    check(strings.count(name) == 1, "source path")
    address = hex(ro + strings.index(name))
    pattern = struct.pack("<QII", len(name), info["line"], info["column"])
    return {base + m.start() - 8 for m in re.finditer(re.escape(pattern), data)
            if m.start() >= 8 and image.slots.get(base + m.start() - 8) == address}


def nearby(image, candidates):
    # Scan only outside the withheld body. The closest referring LEA is a
    # build-specific layout heuristic, not a compiler or linker invariant.
    refs = {}
    sec = image.secs[".text"]
    pattern = rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]"
    for lo, hi in ((sec["address"], START), (END, sec["address"] + sec["size"])):
        data = image.body(lo, hi - lo)
        for m in re.finditer(pattern, data):
            pos = m.end()
            if pos + 4 > len(data):
                continue
            dest = lo + pos + 4 + struct.unpack_from("<i", data, pos)[0]
            if dest in candidates:
                refs.setdefault(dest, []).append(lo + pos)
    ranked = sorted((min(abs(p - START) for p in sites), dest) for dest, sites in refs.items())
    check(len(ranked) >= 2 and ranked[0][0] != ranked[1][0], "location ambiguity")
    return ranked[0][1], len(ranked), ranked[0][0]


def predict(image, raw, fields, locations):
    values = fixed_roles(image)
    for offset, donor in PEERS.items():
        choices = set()
        for start in (0x534A630, 0x5349FF0):
            p = start + donor
            choices.add(p + 4 + struct.unpack("<i", image.body(p, 4))[0])
        check(len(choices) == 1, "peer disagreement")
        values[offset] = choices.pop()
    evidence = []
    for offset, info in locations.items():
        addr, count, distance = nearby(image, location_candidates(image, info))
        values[offset] = addr
        evidence.append(dict(offset=offset, distinct_candidates=count, distance=distance))
    check(set(values) == {o for o, _, _ in fields}, "field coverage")
    placed = bytearray(raw)
    for offset, kind, addend in fields:
        check(kind in (2, 4, 9) and addend == -4 and raw[offset:offset+4] == bytes(4), "field")
        struct.pack_into("<i", placed, offset, values[offset] + addend - START - offset)
    return bytes(placed), values, evidence


def calculate(image):
    raw, fields, locations = inputs()
    linked, values, evidence = predict(image, raw, fields, locations)
    check(image.fdes[START]["end"] == END and image.body(START, END-START) == linked, "target")
    return linked, dict(start=START, end=END, target_sha256=uc.SHA256,
                        source_sha256=digest(raw), linked_sha256=digest(linked),
                        raw_before=sum(a == b for a, b in zip(raw, linked)), raw_after=len(raw),
                        locations=evidence, fields=[dict(offset=o, kind=k, addend=a,
                        address=hex(values[o])) for o, k, a in fields])


if __name__ == "__main__":
    body, report = calculate(uc.load_target())
    check(body == (HERE / "linked.bin").read_bytes(), "linked body")
    check(report == json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_216_2234), "report")
    print("Child netting: 19 fields, 1645 -> 1720 raw-equal bytes")
