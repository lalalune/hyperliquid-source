"""Check the 184 disjoint nested entry windows and re-resolve each operand."""
from collections import Counter
import csv
import json
import struct
from functools import cache

from census import ROOT, HERE, base, byte_progress, oracle, require, sha, unwind, uw


@cache
def source(path, encoding):
    p = ROOT / path
    if encoding == "binary":
        return p.read_bytes()
    require(encoding == "hex", "encoding")
    return bytes.fromhex(p.read_text())


@cache
def data(path):
    return json.loads((ROOT / path).read_bytes())


def call_site(img, copy, i, start):
    # The common arm advances R15 by eight. Some variants take a scalar,
    # a pair, the whole action, or no action argument.
    if i not in (0, 5, 18, 20, 22, 35, 61, 64, 65, 72, 78):
        return oracle.caller(img, copy, i, start)["call"]
    scalar = {18: "498b4f084d8b4710", 22: "498b4f104d8b4718", 35: "498b4f08458b4710",
              61: "498b4f28", 65: "418b4f08", 78: "418b4f08"}
    moves = scalar.get(i, "") + "4889e74c89ee4c89e2" + ("4c89f9" if i == 20 else "")
    prefix = bytes.fromhex(moves + "e8")
    _, router, table, _, _ = oracle.COPIES[copy]
    arm = table + struct.unpack("<i", oracle.read(img, table + 4*i, 4))[0]
    require(router <= arm <= img.exact_fde(router)[1] - len(prefix) - 4, "arm bounds")
    raw = oracle.read(img, arm, len(prefix) + 4)
    require(raw.startswith(prefix) and oracle.rel32(raw, arm, len(prefix)) == start, "special arm")
    return arm + len(prefix) - 1


def frames():
    packets = HERE.parent
    old = data(packets / "RE-010-node115-wrapper-unwind/frames.json")
    groups = data(packets / "RE-010-node115-nested-group-selection/frames.json")
    links = data(HERE / "census.json")
    require(all(p["target_sha256"] == base.X.SHA256 for p in (old, groups, links)), "node")
    records = {int(r["va"], 16): (r["compiled"], r["original"], r["source"]) for r in old["rows"]}
    for start in (0x55412f0, 0x552f980):
        r = groups["frames"][hex(start)]
        records[start] = (r["compiled"], r["target"], None)
    for r in links["records"]:
        records[r["start"]] = (r["compiled_frame"], r["target_frame"], r["source_body_sha256"])
    return records


def check():
    img = base.X.load_image()
    with (HERE.parent / "RE-010-node115-action-entry-inventory/entries.tsv").open() as f:
        rows = [r for r in csv.DictReader(f, delimiter="\t") if r["copy"] in base.REQUEST]
    entries = {int(r["wrapper_va"], 16): r for r in rows}
    require(len(entries) == len(rows) == 184 and
            {(r["copy"], int(r["index"])) for r in rows} ==
            {(copy, i) for copy in base.REQUEST for i in range(92)}, "inventory")
    found = {}
    for w in byte_progress.load_registry(ROOT)["windows"]:
        if w["target"] == "node115" and w["start"] in entries:
            require(w["start"] not in found and w["component"] == "action-dispatch", "owner")
            found[w["start"]] = w
    require(set(found) == set(entries), "missing wrapper")
    stored = frames()
    require(set(stored) == set(entries), "frame inventory")
    image = uw.load_target()
    last = 0
    hashes, arms, totals = set(), set(), Counter()
    for start, row in sorted(entries.items()):
        w = found[start]
        copy, i = row["copy"], int(row["index"])
        arms.add(call_site(img, copy, i, start))
        target = oracle.fde(img, start)
        require(start >= last and w["end"] == start + len(target) and
                int(row["wrapper_bytes"]) == len(target), "extent")
        last = w["end"]
        s = w["source"]
        pos = s["offset"]
        code = source(s["path"], s["encoding"])[pos:pos+len(target)]
        require(sha(code) == s["body_sha256"] and sha(target) == w["target_body_sha256"], "body")
        hashes.add(sha(code))
        pointer = w["relocations"]
        fields = data(pointer["path"])
        for key in pointer["pointer"]:
            fields = fields[key]
        for r in fields:
            require(r["width"] == 4 and r["addend"] == -4 and r["kind"] in (2, 4, 9, 41, 42), "kind")
            require(oracle.rel32(target, start, r["offset"]) == r["target_va"], "operand")
        have, original, digest = stored[start]
        require(digest is None or digest == sha(code), "frame source")
        frame = image.frame(start)
        require(json.loads(json.dumps(frame, default=bytes.hex)) == original, "target frame")
        for key in uw.FIELDS:
            if key == "cfa" and have[key] == original[key] + "00000000":
                totals["padded"] += 1
            else:
                require(have[key] == original[key], key)
        record = dict(start=start, index=i, relocations=fields)
        totals["cleanup_paths"] += len(unwind.cleanup(record, frame, target))
        result = byte_progress.compare(code, target, fields)
        require(result["relocation_qualified"], "text")
        for k in ("bytes", "raw_equal_bytes", "non_relocation_bytes"):
            totals[k] += result[k]
        totals["fields"] += len(fields)
    require(len(arms) == 184, "callers")
    print(base.X.SHA256)
    print(len(arms), "calls to", len(entries), "distinct FDEs,", len(hashes), "distinct compiler bodies")
    print(dict(totals))


if __name__ == "__main__":
    check()
