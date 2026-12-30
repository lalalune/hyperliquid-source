"""Peer and layout-assisted placement of the three #3924 handler families."""
import ast
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

FAMILIES = {
    "childvault": ((0x534a630, 0x5349ff0), 1590, 21, (183, 709, 722)),
    "setglobal": ((0x2830710, 0x5434da0, 0x54358a0), 2801, 33, (60, 83, 1145)),
    "l1vote": ((0x2bef7b0, 0x54cbc70, 0x54cc2e0), 1643, 31, (54, 117, 125, 211, 219, 769)),
}
# Hypotheses for the layout-dependent calls. Validate every entry against
# an already registered, byte-equal helper of the expected extent.
CHOICES = {
    "setglobal": {
        537: (0x238b800, 0x5137a30, 0x5137a30),
        753: (0x2dc9370, 0x4dd9640, 0x4dd9640),
        879: (0x277e390, 0x53db290, 0x53db290),
        1088: (0x234dd40, 0x5b9bec0, 0x5b9aba0),
        1382: (0x2bfa920, 0x54df000, 0x54df490),
        1466: (0x2767d10, 0x5381550, 0x53811a0),
        1518: (0x2767d10, 0x5381550, 0x53811a0),
        1605: (0x27797c0, 0x53d8b10, 0x53d8b10),
        2199: (0x2447830, 0x51da3a0, 0x51da3a0),
        2618: (0x2781b00, 0x53dc1a0, 0x53dc1a0),
        2685: (0x2781b00, 0x53dc1a0, 0x53dc1a0),
        2736: (0x277e390, 0x50f0280, 0x50f0280),
        2783: (0x27797c0, 0x53d8b10, 0x53d8b10),
    },
    "l1vote": {
        310: (0x2ce2ce0, 0x566e8e0, 0x566e8e0),
        1292: (0x2ce2ce0, 0x566e8e0, 0x566e8e0),
        1577: (0x2ca1930, 0x563cb50, 0x563cb50),
        1625: (0x2ca1930, 0x563cb50, 0x563cb50),
    },
}


def _strict_object_pairs_214_2134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(ok, why):
    if not ok:
        raise ValueError(why)


def digest(blob):
    return sha256(blob).hexdigest()


def load(group):
    starts, size, count, positions = FAMILIES[group]
    src = ITEMS / ("RE-010-i3924-ad23-" + group)
    objects = bytes.fromhex((src / "rebuilt.hex").read_text())
    records = json.loads((src / "records.json").read_bytes())["records"]
    result = {}
    for va in starts:
        rec, = [r for r in records if r["start"] == va]
        pos = rec["source_offset"]
        body = objects[pos:pos+size]
        check(len(body) == size and digest(body) == rec["source_body_sha256"], "compiler object")
        fields = [(r["offset"], r["kind"], r["addend"], r["symbol"]) for r in rec["relocations"]]
        check(len(fields) == count, "field count")
        end = 0
        for p, kind, add, _ in fields:
            check(p >= end and body[p:p+4] == bytes(4) and kind in (2, 4, 9), "field")
            check(add == (24 if group == "l1vote" and p == 878 else -4), "addend")
            end = p + 4
        result[va] = (body, fields)
    lower, upper = (result[x][0] for x in starts[-2:])
    adjusted = bytearray(lower)
    for p in positions:
        word, = struct.unpack_from("<I", lower, p)
        struct.pack_into("<I", adjusted, p, word + 0xb70)
    check(adjusted == upper, "layout")
    if len(starts) == 3:
        check(result[starts[0]][0] == lower, "central layout")
    return result


def table_in(ro, base, start, offsets):
    check(len(offsets) == 14 and base % 4 == 0, "table shape")
    hits = []
    goal = start + offsets[0] - base
    for j, (value,) in enumerate(struct.iter_unpack("<i", ro[:len(ro)//4*4])):
        if value != goal-4*j or 4*j+56 > len(ro):
            continue
        at = base + 4*j
        arms = struct.unpack_from("<14i", ro, 4*j)
        if all(at+delta == start+arm for delta, arm in zip(arms, offsets)):
            hits.append(at)
    check(len(hits) == 1, "table uniqueness")
    return hits[0]


def tables(image):
    src = ITEMS / "RE-010-i3924-ad23-l1vote/records.json"
    sec = image.secs[".rodata"]
    ro = memoryview(image.data)[sec["offset"]:sec["offset"]+sec["size"]]
    result = {}
    for row in json.loads(src.read_bytes())["records"]:
        refs = row["jump_tables"]["relocations"]
        check([r["offset"] for r in refs] == list(range(0, 56, 4)), "table fields")
        offsets = [r["addend"]-r["offset"] for r in refs]
        addr = row["start"]
        result[addr] = table_in(ro, sec["address"], addr, offsets)
    return result


def constant(path, variable):
    tree = ast.parse((ITEMS / path).read_text())
    node, = [n for n in tree.body if isinstance(n, ast.Assign)
             and isinstance(n.targets[0], ast.Name) and n.targets[0].id == variable]
    return ast.literal_eval(node.value)


def anchors(image):
    cases = constant("RE-006-i3915-flush-update/verify.py", "CASES")
    net = {}
    for tag, child, fn, off, _ in cases:
        if tag in ("perp_low", "perp_high"):
            check(fn in image.fdes and child in image.fdes, "netting boundary")
            call = image.body(fn+off, 5)
            check(call[0] == 0xe8 and fn+off+5+struct.unpack_from("<i", call, 1)[0] == child,
                  "flush call")
            net[tag] = fn
    expected = constant("RE-012-info-market-universe-115/settings.py", "expected")
    applies = []
    for site, (fn, offset) in expected.items():
        if offset != 128:
            continue
        check(fn <= site < image.fdes[fn]["end"], "application boundary")
        call = image.body(site, 6)
        check(call[:2] == b"\xff\x15" and site+6+struct.unpack_from("<i", call, 2)[0] == 0x64e6c20,
              "settings call")
        applies.append(fn)
    low, high, timed = sorted(applies)
    return (net["perp_low"], net["perp_high"]), (low, timed, high)


def helpers(image):
    files = {}
    records = json.loads((HERE / "helpers.json").read_bytes())
    expected = {addr for mapping in CHOICES.values() for group in mapping.values() for addr in group}
    check(set(records) == {hex(a) for a in expected}, "helper list")
    for address, (path, ident) in records.items():
        if path not in files:
            files[path] = {r["id"]: r for r in json.loads((ROOT / path).read_bytes())["windows"]}
        w = files[path][ident]
        addr = int(address, 16)
        check(w["start"] == addr and image.fdes[addr]["end"] == w["end"], "helper extent")
        check(digest(image.body(addr, w["end"]-addr)) == w["target_body_sha256"]
              == w["source"]["body_sha256"], "registered helper")


def predict(group, start, cases, peers, table, calls):
    starts, size, _count, _positions = FAMILIES[group]
    index = starts.index(start)
    check(set(peers) == set(starts)-{start}, "peer set")
    body, fields = cases[start]
    output, log = bytearray(body), []
    for i, (pos, kind, add, symbol) in enumerate(fields):
        if pos in CHOICES.get(group, {}):
            dest = CHOICES[group][pos][index]
            basis = "registered"
        elif group == "childvault" and pos == 1323:
            check("3net" in symbol, "netting symbol")
            dest, basis = calls[0][index], "flush"
        elif group == "l1vote" and pos == 1453:
            check("5apply" in symbol, "apply symbol")
            dest, basis = calls[1][index], "settings"
        elif group == "l1vote" and pos in (170, 264, 878):
            check(kind == 2 and symbol == ".rodata.process", "table field")
            dest, basis = table[start], "table"
        else:
            values = set()
            for other, peer in peers.items():
                check(len(peer) == size and cases[other][1][i] == fields[i], "peer role")
                values.add(other + pos + struct.unpack_from("<i", peer, pos)[0] - add)
            check(len(values) == 1, "peer consensus")
            dest, basis = values.pop(), "peer"
        if basis in ("registered", "settings", "flush"):
            check(kind == 4 and body[pos-1] == 0xe8, "direct call")
        struct.pack_into("<i", output, pos, dest + add - start - pos)
        log.append(dict(offset=pos, basis=basis, symbol_address=hex(dest)))
    return bytes(output), log


def calculate(image):
    helpers(image)
    table, calls = tables(image), anchors(image)
    records, blob, counts = [], bytearray(), Counter()
    for group, (starts, size, _count, _positions) in FAMILIES.items():
        cases = load(group)
        for start in starts:
            check(image.fdes[start]["end"] == start+size, "target extent")
            others = {a: image.body(a, size) for a in starts if a != start}
            linked, fields = predict(group, start, cases, others, table, calls)
            counts.update(row["basis"] for row in fields)
            target = image.body(start, size)
            check(target == linked, f"placement {start:#x}")
            raw = cases[start][0]
            records.append(dict(start=start, offset=len(blob), source_sha256=digest(raw),
                                linked_sha256=digest(linked), fields=fields, raw_after=size,
                                raw_before=sum(x == y for x, y in zip(raw, target))))
            blob.extend(linked)
    check(counts == Counter(peer=169, registered=51, table=9, settings=3, flush=2), "basis counts")
    return bytes(blob), dict(target_sha256=uc.SHA256, counts=dict(counts), records=records)


if __name__ == "__main__":
    blob, report = calculate(uc.load_target())
    check(blob == (HERE / "placed.bin").read_bytes(), "placed body")
    check(report == json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_214_2134), "report")
    print("Eight dispatch handlers: 234 fields, 16512 bytes")
