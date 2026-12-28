"""Predict provisional NodeIp operands without reading any of the 13 target bodies."""
from collections import Counter, defaultdict
import csv
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

ITEMS = ROOT / "research/work-items"
SHARDS = ROOT / "research/byte-windows"


def check(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def scope():
    with (ITEMS / "RE-001-node115-identity-gate-scopes/missing.tsv").open() as f:
        rows = [r for r in csv.DictReader(f, delimiter="\t") if r["component"] == "transport"]
    active = [r for r in rows if r["published"] == "none" and int(r["differing"])]
    check(len(active) == 13 and sum(int(r["differing"]) for r in active) == 769, "provisional set")
    check(len({r["address"] for r in active}) == len(active), "duplicate provisional row")
    visitors = defaultdict(list)
    for row in rows:
        if row["published"] != "none" and int(row["bytes"]) in (236, 262):
            visitors[int(row["bytes"])].append(int(row["address"], 16))
    check(len(visitors[236]) == 2 and len(visitors[262]) == 3, "published visitors")
    seen = visitors[236] + visitors[262]
    check(len(set(seen)) == len(seen), "duplicate visitor row")
    return active, visitors


def sources():
    # Original Rust role lists precede the partial placement passes.
    result = {}
    for kind in ("serialize", "deserialize"):
        doc = read(ITEMS / f"RE-010-alt-action-{kind}rs/comparison.json")
        for rec in doc["records"]:
            src = rec if kind == "serialize" else doc["sources"][rec["source"]]
            if not src.get("refers") or len(src["relocations"]) != len(src["refers"]):
                continue
            fields = [(f["offset"], f["kind"], f["addend"], json.dumps(role))
                      for f, role in zip(src["relocations"], src["refers"], strict=True)]
            check(len({f[0] for f in fields}) == len(fields), "duplicate source field")
            value = (src["symbol"], fields)
            check(result.get(rec["start"], value) == value, "duplicate source start")
            result[rec["start"]] = value
    return result


def read_data(image, section, addr, n):
    check(n > 0, "read length")
    offset = image._offset(section, addr)
    image._offset(section, addr+n-1)
    raw = image.data[offset:offset+n]
    check(len(raw) == n, "short read")
    return raw


def nearest(candidates, start):
    check(candidates, "nearest candidates")
    return min(candidates, key=lambda x: (abs(x-start), x))


def table(data, base, start, arms):
    # A signed table entry is the destination minus the table base.
    check(len(arms) >= 2 and base % 4 == 0 and arms[0] >= 0
          and all(a < b for a, b in zip(arms, arms[1:])), "table inputs")
    found = []
    for p in range(0, len(data)-4*len(arms)+1, 4):
        if data[p] != (start+arms[0]-base-p) & 255:
            continue
        if all(base+p+struct.unpack_from("<i", data, p+4*j)[0] == start+x for j, x in enumerate(arms)):
            found.append(base+p)
    check(len(found) == 1, "nonunique jump table")
    return found[0]


def typed(image):
    code = read(SHARDS / "dep-vendored-crates-05.json")["windows"]
    string_fmt, = [w["start"] for w in code if "17hd4035b1b3594e2a2E" in w["label"]]
    expected = []
    for w in code:
        if "17h73913cd6b2f0e796E" not in w["label"] or w["end"]-w["start"] != 25:
            continue
        start = w["start"]
        body = image.body(start, 25)
        if body[11:14] == b"\x48\x8d\x35" and body[18:23] == b"\xba\x12\0\0\0":
            ptr = start+18+struct.unpack_from("<i", body, 14)[0]
            if read_data(image, ".rodata", ptr, 18) == b"variant identifier":
                expected.append(start)
    formats = {hex(x): x for x in expected + [string_fmt]}
    tables = defaultdict(list)
    for at, value in image.slots.items():
        if value not in formats:
            continue
        dest = formats[value]
        header = struct.pack("<QQQ", 0, 16, 8) if dest == string_fmt else struct.pack("<QQQ", 0, 0, 1)
        if read_data(image, ".data.rel.ro", at-24, 24) == header:
            tables[dest].append(at-24)
    byte_visitors = [w["start"] for w in read(SHARDS / "fp-transport.json")["windows"]
                     if w["label"].startswith("NodeIp::visit_bytes (RMP, Ip)")]
    expected = [a for a in expected if a in (0x26a1530, 0x4229750, 0x5a2ee70)]
    check(len(expected) == len(byte_visitors) == 3, "typed anchors")
    return expected, string_fmt, tables, byte_visitors, code


def context(name, fields, idx):
    tier = any("13invalid_value" in r[3] for r in fields) if "EnumDeserializer" in name else None
    after = fields[idx+1][3] if idx+1 < len(fields) else None
    return name, tier, after


def select(meta, omitted):
    peers = defaultdict(list)
    for start, (name, fields) in meta.items():
        if start in omitted:
            continue
        for i, (off, kind, add, role) in enumerate(fields):
            peers[kind, add, role].append((start, off, context(name, fields, i)))

    def peer(start, idx):
        name, fields = meta[start]
        off, kind, add, role = fields[idx]
        own = context(name, fields, idx)

        def rank(rec):
            addr, pos, ctx = rec
            return (ctx[0] != own[0], ctx[1] != own[1], role == '["data", null]' and ctx[2] != own[2],
                    abs(addr-start), addr, pos)
        candidates = [rec for rec in peers[kind, add, role] if rec[0] != start]
        check(candidates, "provisional donor")
        addr, pos, _ = min(candidates, key=rank)
        check(addr not in omitted, "provisional donor")
        return addr, pos
    return peer


def recover(image, address, pos):
    return address + pos + 4 + struct.unpack("<i", image.body(address+pos, 4))[0]


def json_errors(image, visitors, code):
    # The published JSON visit_byte_buf pair calls the second of two
    # adjacent copies of the same unknown_variant specialization.
    family = [w for w in code if "serde_core2de5Error15unknown_variant" in w["label"]]
    examples = {recover(image, v, 117) for v in visitors[236]}
    symbols = {w["label"].split(" ")[-1] for w in family if w["start"] in examples}
    check(len(symbols) == 1, "JSON error specialization")
    group = {w["start"]: w["end"] for w in family if w["label"].split(" ")[-1] in symbols}
    strides = {a-max(x for x in group if x < a) for a in examples}
    check(len(strides) == 1, "specialization spacing")
    stride, = strides
    seconds = sorted(a for a in group if a-stride in group)
    check(len(seconds) == 3 and examples <= set(seconds), "JSON error pairs")
    return seconds


def predict(image, inputs):
    rows, visitors = scope()
    meta = sources()
    omitted = {int(r["address"], 16) for r in rows}
    choose = select(meta, omitted)
    expected, fmt, tables, handlers, windows = typed(image)
    errors = json_errors(image, visitors, windows)
    section = image.secs[".rodata"]
    ro = memoryview(image.data)[section["offset"]:section["offset"]+section["size"]]
    output, log = bytearray(), []
    for row, rec in zip(rows, inputs, strict=True):
        start = int(row["address"], 16)
        size = int(row["bytes"])
        check(row["window_id"] == rec["id"] and rec["start"] == start, "identity")
        fields = meta[start][1]
        by_pos = {f[0]: i for i, f in enumerate(fields)}
        src = rec["source"]
        with (ROOT / src["path"]).open("rb") as f:
            f.seek(src["offset"])
            raw = f.read(size)
        check(len(raw) == size and digest(raw) == src["body_sha256"], "object")
        placed, decisions = bytearray(raw), []
        end = 0
        for p, kind, add in rec["fields"]:
            i = by_pos[p]
            check(fields[i][:3] == (p, kind, add) and add == -4 and p >= end
                  and raw[p:p+4] == bytes(4), "compiler field")
            role, detail = json.loads(fields[i][3])
            peer = None
            if role == "table":
                dest = table(ro, section["address"], start, detail)
                basis = "jump table"
            elif role == "symbol" and "14visit_byte_buf" in detail:
                dest, basis = nearest(visitors[262 if size == 733 else 236], start), "byte buffer visitor"
            elif role == "symbol" and "11visit_bytes" in detail:
                dest, basis = nearest(handlers, start), "byte visitor"
            elif role == "symbol" and "15unknown_variant" in detail and size in (451, 281):
                dest, basis = nearest(errors, start), "JSON error pair"
            elif (role == "strings" and detail != ["4970"]) or (role == "data" and p in (92, 113, 570, 571)):
                peer = choose(start, by_pos[219 if size == 733 else 145])
                ip = recover(image, *peer)
                if role == "data":
                    dest, basis = nearest(tables[fmt], ip), "string vtable"
                else:
                    dest, basis = ip+16, "variant index text"
                    address = int(image.slots[dest], 16)
                    literal, = detail
                    data = bytes.fromhex(literal)
                    check(read_data(image, ".rodata", address, len(data)) == data, "variant bytes")
            else:
                peer = choose(start, i)
                dest, basis = recover(image, *peer), "same role"
                if role == "data" and p in (216, 490, 518):
                    dest = nearest(tables[nearest(expected, start)], dest)
                    basis = "identifier vtable"
            struct.pack_into("<i", placed, p, dest + add - start - p)
            decisions.append(dict(offset=p, destination=hex(dest), basis=basis, peer=list(peer) if peer else None))
            end = p + 4
        log.append(dict(start=start, offset=len(output), size=size, linked_sha256=digest(placed), gain=sum(x != y for x, y in zip(raw, placed)),
                        decisions=decisions))
        output.extend(placed)
    return bytes(output), log


def validate_inputs(inputs):
    groups = defaultdict(list)
    for rec in inputs:
        groups[rec["relocations"]["path"]].append(rec)
    for path, group in groups.items():
        metadata = read(ROOT / path)
        for rec in group:
            fields = metadata
            for index in rec["relocations"]["pointer"]:
                fields = fields[index]
            check([(f["offset"], f["kind"], f["addend"]) for f in fields]
                  == [tuple(f) for f in rec["fields"]], "source field set")


def calculate(image):
    inputs = read(HERE / "inputs.json")
    validate_inputs(inputs)
    data, records = predict(image, inputs)
    rows, _ = scope()
    for row, rec in zip(rows, records, strict=True):
        start, p, size = rec["start"], rec["offset"], rec["size"]
        check(image.fdes[start]["end"] == start + size, "function extent")
        check(data[p:p+size] == image.body(start, size), "placement")
        check(rec["gain"] == int(row["differing"]), "gain")
    counts = Counter(d["basis"] for r in records for d in r["decisions"])
    check(sum(counts.values()) == 210 and counts["identifier vtable"] == 8, "rule counts")
    check(len(data) == 6307 and sum(r["gain"] for r in records) == 769, "totals")
    return data, dict(target_sha256=uc.SHA256, counts=counts, records=records)


if __name__ == "__main__":
    data, report = calculate(uc.load_target())
    check(data == (HERE / "placed.bin").read_bytes(), "placement output")
    check(report == read(HERE / "records.json"), "decision trace")
    print("Provisional NodeIp: 13 windows, 5538 -> 6307 bytes, 210 fields")
