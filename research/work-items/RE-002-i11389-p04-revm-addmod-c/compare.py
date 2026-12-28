"""Issue 11389. Compare the compiled revm-interpreter 41.0.0 ADDMOD handler with the opcode-8 handler of table 0x649eea0.

python3 compare.py               check records.json and bodies.bin against node #115 (no build needed)
python3 compare.py --write OUT   take the compiled body from a build.py output directory and rewrite both files
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy

HERE = Path(__file__).resolve().parent
LAZY = runpy.run_path(str(HERE.parent / "RE-002-i11389-revm-lazy-opcodes/census.py"), run_name="addmod_c")
TABLE, OPCODE, START = 0x649eea0, 0x08, 0x546b020
STEM = "_ZN16revm_interpreter12instructions10arithmetic6addmod17h"
WIDTH4 = {2, 4, 9, 41, 42}


def require(ok, text):
    if not ok:
        raise ValueError(text)


def digest(data):
    return sha256(data).hexdigest()


def target(image):
    slots = [s for s in image.slots.get(START, []) if s[0] == TABLE]
    require(slots == [(TABLE, OPCODE)], "slot: opcode 8 of table 0x649eea0 must name the FDE at 0x546b020")
    return image.read(START, image.fdes[START])


def measure(node, body, fields):
    masked = {f["offset"] + i for f in fields for i in range(f["width"])}
    require(all(f["width"] == 4 and f["offset"] + 4 <= len(body) for f in fields), "relocation field")
    differ = [i for i in range(min(len(node), len(body))) if node[i] != body[i] and i not in masked]
    return dict(raw_equal_bytes=sum(a == b for a, b in zip(node, body)), masked_bytes=len(masked),
                differing_unmasked_offsets=differ, same_length=len(node) == len(body))


def compiled(out):
    rows = []
    for path in sorted((Path(out) / "boxed").glob("*.o")):
        for symbol, body, rel in LAZY["functions"](path.read_bytes()):
            if symbol.startswith(STEM):
                require(all(t in WIDTH4 for _, t, _, _ in rel), "relocation width")
                rows.append((symbol, body, [dict(offset=o, width=4, type=t, addend=a, symbol=re.sub(r"\.llvm\.\d+", "", s))
                                            for o, t, a, s in rel]))
    require(len(rows) == 1, "expected one addmod body, found %d" % len(rows))
    return rows[0]


def write(out):
    image = LAZY["Image"]()
    node = target(image)
    symbol, body, fields = compiled(out)
    row = dict(start=START, end=START + len(node), table="%x" % TABLE, opcode=OPCODE, symbol=symbol,
               source_offset=0, source_body_sha256=digest(body), target_body_sha256=digest(node),
               length=len(body), relocations=fields, **measure(node, body, fields))
    (HERE / "bodies.bin").write_bytes(body)
    doc = dict(schema=1, target="node115", bodies_sha256=digest(body), records=[row])
    (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    return doc


def check(doc, blob, image=None):
    image = image or LAZY["Image"]()
    require(doc["bodies_sha256"] == digest(blob), "bodies digest")
    require(len(doc["records"]) == 1, "one record")
    row = doc["records"][0]
    node = target(image)
    body = blob[row["source_offset"]:row["source_offset"] + row["length"]]
    require(row["start"] == START and row["end"] == START + len(node), "extent")
    require(digest(body) == row["source_body_sha256"] and digest(node) == row["target_body_sha256"], "body digest")
    require(row["symbol"].startswith(STEM), "symbol")
    got = measure(node, body, row["relocations"])
    for key, value in got.items():
        require(row[key] == value, "%s: recorded %r, measured %r" % (key, row[key], value))
    require(got["same_length"] and got["differing_unmasked_offsets"], "this packet records a same-extent near miss")
    return got


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write")
    a = ap.parse_args()
    if a.write:
        write(a.write)
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    got = check(doc, (HERE / "bodies.bin").read_bytes())
    print("0x%x %d B: raw-equal %d, masked %d, differing unmasked bytes %d" % (
        START, doc["records"][0]["length"], got["raw_equal_bytes"], got["masked_bytes"], len(got["differing_unmasked_offsets"])))


if __name__ == "__main__":
    main()
