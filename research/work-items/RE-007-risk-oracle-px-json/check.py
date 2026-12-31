"""Check the complete OraclePx StrRead reader and its bindings on #115."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
BASE = PACKETS / "RE-002-node115-elf-json-struct-readers"
sys.path[:0] = [str(BASE), str(PACKETS / "RE-007-node115-risk-question-entry")]
import replay as readers
import verify as elf

require = readers.require
VA, SIZE = 0x40be8a0, 2504
PX = 0x3f0f350


def cfi(path, starts, size):
    rows = []
    active = False
    with subprocess.Popen(['readelf', '-wF', path], stdout=subprocess.PIPE, text=True) as proc:
        for line in proc.stdout:
            if ' FDE ' in line or ' CIE ' in line:
                m = re.search(r'pc=([0-9a-f]+)\.\.([0-9a-f]+)', line)
                active = False
                if m:
                    base, end = (int(i, 16) for i in m.groups())
                    active = base in starts and end-base == size
                    if active:
                        rows.append([])
            elif active and line.strip():
                fields = line.split()
                if fields[0] == "LOC":
                    rows[-1].append(fields)
                elif re.fullmatch('[0-9a-f]{16}', fields[0]):
                    rows[-1].append([int(fields[0], 16)-base, *fields[1:]])
        require(proc.wait() == 0, "readelf")
    return rows


def build(directory):
    readers.KINDS = ("second",)
    models = [m for m in readers.extract(directory) if "at_40be8a0" in m["role"]]
    model, = [m for m in models if m["role"].startswith(readers.READER)]
    hits, prices = [], []
    for unit in (directory / "second/objects").glob("*.o"):
        for name, (body, reloc) in elf.functions(unit.read_bytes()).items():
            if "OraclePx" in name and body.hex() == model["body"]:
                hits.append((unit, name, body, reloc))
            if "3qty" in name and "2Px" in name and "deserialize" in name and "StrRead" in name:
                prices.append(body)
    unit, name, body, reloc = hits[0]
    require(len(hits) == 1 and len(body) == SIZE, "unique full function")
    require([(r["offset"], r["kind"]) for r in reloc] ==
            [(f["offset"], f["kind"]) for f in model["fields"]], "object RELA")
    price, = prices
    print(directory, name, len(body), elf.sha(body), "Px", len(price), elf.sha(price))
    rows, = cfi(unit, {0}, SIZE)
    return models, reloc, rows, price


def outside_edges(report):
    previous = json.loads((BASE / "records.json").read_text())
    require(previous["target_sha256"] == readers.SHA, "outside target")
    outside = {c["role"]: c["targets"] for c in previous["calls"] if c["crate"] == "second"}
    # LatestValue has an opaque nonzero field read by the same helper.
    price_role, = [key for key, values in outside.items() if values == [PX] and "NonZeroValue" in key]
    outside["<Px as Deserialize>::deserialize::<&mut Deserializer<StrRead>>"] = outside[price_role]
    outside["<<at_40be8a0::OraclePx as Deserialize>::__Visitor as Expected>::fmt"] = [0x38dba00]
    for call in report["calls"]:
        require(call["targets"] == outside[call["role"]] and len(call["targets"]) == 1,
                "outside binding " + call["role"])
    print("consistent roles including vtable entries", len(report["calls"]))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print("node #115", readers.SHA)
    a, b = map(build, args.builds)
    require(a == b, "two builds")
    models, rel, rows, price = a
    t = readers.Image()
    require(t.fdes[VA] == VA + SIZE and t.fdes[PX] == PX + 1638, "target extents")
    require(t.fdes[0x3fd3ce0] == 0x3fd40b2, "caller extent")
    for site in (0x3fd3dc7, 0x3fd3e1b, 0x3fd3e6f):
        raw = t.read(site, 5, ".text")
        require(raw == b"\xe8" + struct.pack("<i", VA - site - 5), "array call")
        print(hex(site), raw.hex(), "->", hex(VA))
    require(len(rows) > 5 and [rows] == cfi(elf.TARGET, {VA}, SIZE), "relative CFI")
    print("relative CFI", rows)
    report = readers.replay(models)
    outside_edges(report)
    rec, = report["records"]
    require(rec["start"] == VA and rec["title"] == "struct OraclePx", "identity")
    model = models[rec["model"]]
    body = bytes.fromhex(model["body"])
    captured = t.read(VA, SIZE, ".text")
    result = elf.bp.compare(body, captured, elf.strip(rel))
    require(result["relocation_qualified"] and result["raw_equal_bytes"] == rec["raw_equal"] == 2229
            and rec["outside"] == 2224, "complete comparison")
    edges = readers.match(model, captured, VA, t)
    require(edges is not None, "target data")
    for off in range(SIZE):
        changed = bytearray(captured)
        changed[off] ^= 1
        require(readers.match(model, changed, VA, t) != edges, f"undetected byte {off}")
    for wrong in (captured[1:], captured + b"\0", t.read(VA + 1, SIZE, ".text")):
        require(not readers.maps.same(model, wrong), "boundary")
    print("rejected 2504 single-bit changes and 3 bad boundaries")
    print(hex(VA), rec["raw_equal"], "/", SIZE, "raw;", rec["outside"], "outside", len(rel), "RELA")
    print("Px mismatch", len(price), "vs", t.fdes[PX] - PX)
    rec.update(id="node115-risk-oracle-px-json-40be8a0",
               label="OraclePx JSON reader: u/last_update_time, p/px, d/daily_px",
               target_body_sha256=rec["sha256"], source_body_sha256=elf.sha(body),
               source_offset=0, body_length=SIZE, relocations=elf.resolve(rel, captured, VA))
    report["price_helper"] = dict(start=PX, target_length=1638, source_length=len(price),
                                  target_sha256=elf.sha(t.read(PX, 1638, ".text")), source_sha256=elf.sha(price))
    report["cfi"] = rows
    for name, content in (("records.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()),
                          ("bodies.bin", body), ("price.bin", price)):
        if args.write:
            (HERE / name).write_bytes(content)
        require((HERE / name).read_bytes() == content, name)
        print(elf.sha(content), name)


if __name__ == "__main__":
    main()
