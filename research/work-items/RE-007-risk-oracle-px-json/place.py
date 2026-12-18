"""Predict all OraclePx operands from witnesses outside its FDE, then compare."""
from collections import defaultdict
import json
import re
import struct

from check import BASE, HERE, VA, SIZE, elf, readers, require


def key(field):
    return json.dumps({k: v for k, v in field.items() if k != "offset"}, sort_keys=True)


def witnesses(t):
    prior = json.loads((BASE / "records.json").read_text())
    require(prior["target_sha256"] == readers.SHA, "outside target")
    by_key, lengths = defaultdict(set), set()
    pool, prices = defaultdict(set), set()
    for record in prior["records"]:
        start, end = record["start"], record["end"]
        if not 0x3f00000 <= start < 0x4200000:
            continue
        require(end <= VA or start >= VA + SIZE, "outside only")
        code = t.read(start, end-start, ".text")
        require(elf.sha(code) == record["sha256"], "witness digest")
        for field in prior["models"][record["model"]]["fields"]:
            off = field["offset"]
            value, = struct.unpack_from("<i", code, off)
            address = start + off + value - field["addend"]
            by_key[key(field)].add(address)
            if record["title"] == "struct LatestValue" and "NonZeroValue" in field.get("role", ""):
                prices.add(address)
            if "bytes" in field:
                width = len(field["bytes"]) // 2
                if width in (8, 16) and address % width == 0:
                    pool[width].add(address)
            if "words" in field and "bytes" in field["words"][0]:
                string = bytes.fromhex(field["words"][0]["bytes"])
                if string.startswith(b"struct ") and string.endswith(b" elements"):
                    require(t.read(t.relative[address], len(string), ".rodata") == string, "title")
                    lengths.add((address, t.relative[address]+len(string)))
    return by_key, lengths, pool, prices


def one(values):
    value, = set(values)
    return value


def main():
    t = readers.Image()
    report = json.loads((HERE / "records.json").read_text())
    rec, = report["records"]
    require(report["target_sha256"] == readers.SHA and rec["start"] == VA, "target")
    model = report["models"][rec["model"]]
    body = (HERE / "bodies.bin").read_bytes()
    require(body.hex() == model["body"] and len(body) == SIZE, "source")
    keys, lengths, pool, prices = witnesses(t)
    ro = next(s for s in t.sections if s["name"] == ".rodata")
    base = ro["address"]
    data = t.read(base, ro["size"], ".rodata")

    alternatives = {}

    def nearest(candidates, anchors=None):
        if anchors is None:
            anchors = {b for b, _ in lengths}
        scored = sorted((min(abs(a-b) for b in anchors), a) for a in set(candidates))
        require(scored and (len(scored) == 1 or scored[0][0] < scored[1][0]), "unique closest data pool")
        if len(scored) > 1:
            alternatives[scored[0][1]] = scored[1][1]
        return scored[0][1]

    def predict(f):
        if key(f) in keys:
            return one(keys[key(f)]), "outside reader"
        if f.get("role", "").startswith("<Px as Deserialize>"):
            return one(prices), "LatestValue nonzero price"
        if "table" in f:
            # Each signed table entry is relative to the start of the table.
            targets = [VA + delta for delta in f["table"]]
            tables = []
            for i in range(0, len(data) - 19, 4):
                at = base + i
                if at + struct.unpack_from("<i", data, i)[0] == targets[0]:
                    if [at+n for n in struct.unpack_from("<5i", data, i)] == targets:
                        tables.append(at)
            return one(tables), "jump table"
        if "bytes" in f:
            s = bytes.fromhex(f["bytes"])
            if s == b"px":
                return one(end for _, end in lengths if t.read(end, 2, ".rodata") == s), "pooled after title"
            require(len(s) in (8, 16), "fixed width alias")
            hits = [base+m.start() for m in re.finditer(s, data) if (base+m.start()) % len(s) == 0]
            return nearest(hits, pool[len(s)]), "nearest aligned constant pool"
        words = f["words"]
        if "bytes" in words[0]:
            s = bytes.fromhex(words[0]["bytes"])
            starts = {base+m.start() for m in re.finditer(s, data)}
            return nearest(p for p, dest in t.relative.items() if dest in starts and
                           readers.words(words, p, t) == []), "nearby length description"
        require("OraclePx" in words[-1]["role"], "visitor")
        return nearest(p-24 for p, dest in t.relative.items() if dest == 0x38dba00 and
                       readers.words(words, p-24, t)), "nearby registered visitor vtable"

    print("node #115", readers.SHA, "outside length descriptors", len(lengths))
    placed = bytearray(body)
    offsets = []
    swaps = {}
    for f, rela in zip(model["fields"], rec["relocations"], strict=True):
        off = f["offset"]
        require((off, f["addend"], f["kind"], 4) ==
                (rela["offset"], rela["addend"], rela["kind"], rela["width"]), "raw RELA")
        require(f["addend"] == -4 and f["kind"] in (2, 4, 9), "RELA")
        dest, why = predict(f)
        struct.pack_into("<i", placed, off, dest + f["addend"] - VA - off)
        if dest in alternatives:
            swaps[off] = alternatives[dest]
        offsets.append(off)
        print(off, hex(dest), why)
    require(len(offsets) == 70, "field count")
    captured = t.read(VA, SIZE, ".text")
    require(placed == captured, "placed bytes")
    for off in offsets:
        shifted = bytearray(placed)
        struct.pack_into("<i", shifted, off, struct.unpack_from("<i", placed, off)[0] + 8)
        require(shifted != captured, "shift")
    for off, wrong in swaps.items():
        changed = bytearray(placed)
        struct.pack_into("<i", changed, off, wrong - 4 - VA - off)
        require(changed != captured, "wrong pool accepted")
        print("rejected next pool", off, hex(wrong))
    require(len(swaps) == 4, "pool controls")
    print("placed", len(placed), elf.sha(placed), "shift controls", len(offsets))


if __name__ == "__main__":
    main()
