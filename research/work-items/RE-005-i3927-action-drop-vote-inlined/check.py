"""RE-005 #3927: the Action destructor 0x2ab23d0 of node #115, which holds the VoteGlobalAction destructor inline, and its jump tables.
The comparison is the one of RE-005-i3912-action-drop-units-2; the captured binary is read as data and never run."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
START, SIZE = 0x2ab23d0, 4909
TABLES = {0x603870: 90, 0x6039d8: 17, 0x603a1c: 11, 0x603a48: 110}  # address: cells
SHARD = "research/data-windows/fp-action-wire-3927-action-drop-tables.json"
units = runpy.run_path(str(PACKETS / "RE-005-i3912-action-drop-units-2/check.py"))
units["check"].__globals__.update(CASES={START: ("inlined-7", "Action", SIZE)}, CONTROLS=("control-inlined-8", "control-user-7"))
R, image = units["R"], units["image"]


def tables(doc):
    """The table bytes from the compiled case offsets, placed at the addresses that the operands of #115 give."""
    row, = R.unpack(doc)
    cells = {}
    for q, (kind, cases) in zip(row["relocations"], row["refers"], strict=True):
        if kind == "table":
            cells[image.operand(START, q["offset"])] = cases
    assert cells.keys() == TABLES.keys()
    # The compiler puts the four tables into one section. The first list therefore runs on to the end of the last table, and there it has
    # each case less the distance from the first table to its own.
    first = min(TABLES)
    assert cells[first] == [c + first - a for a, n in TABLES.items() for c in cells[a][:n]]
    return {a: b"".join(struct.pack("<i", START + c - a) for c in cells[a][:n]) for a, n in TABLES.items()}


def check_tables(doc, blob):
    placed = tables(doc)
    assert b"".join(placed.values()) == blob and len(blob) == 912
    refused = 0
    for a, raw in placed.items():
        assert image.at(a, len(raw)) == raw
        for at in range(0, len(raw), 4):
            other = raw[:at] + struct.pack("<i", struct.unpack_from("<i", raw, at)[0] + 1) + raw[at + 4:]
            refused += image.at(a, len(raw)) != other
    assert refused == sum(TABLES.values())
    print("jump tables", [(hex(a), n) for a, n in TABLES.items()], len(blob), "bytes equal;", refused, "moved cases refused")


def register(doc):
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    R.PREFIX = "node115-aw-action-drop-vote-inlined-"
    print("registered", R.register(image, R.unpack(doc)))
    pins = json.loads((R.ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
    for name in ("bodies.bin", "comparison.json"):
        pins[R.REL + "/" + name] = R.digest((HERE / name).read_bytes())
    units["base"]["replace_windows"](R.ROOT, {}, pins)
    windows, at = [], 0
    for a, raw in tables(doc).items():
        digest = hashlib.sha256(raw).hexdigest()
        windows.append(dict(
            id="node115-aw-action-drop-table-%x" % a, target="node115", component="action-wire",
            label="jump table of %#x, %d cases (%#x)" % (START, TABLES[a], a), section=".rodata", address=a, size=len(raw),
            target_body_sha256=digest,
            source=dict(path=R.REL + "/tables.bin", encoding="binary", offset=at, length=len(raw), body_sha256=digest),
            source_kind="Case offsets of the compiled function (rustc 1.95.0), placed at the #115 addresses",
            boundary_basis="Starts where the lea of the function points and ends at the next table or with the last compiled case",
            evidence=R.REL + "/comparison.json", relocations=None))
        at += len(raw)
    (R.ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=windows), separators=(",", ":")) + "\n", encoding="utf-8")
    path = R.ROOT / "research/data-windows.json"
    index = json.loads(path.read_text(encoding="utf-8"))
    if SHARD not in index["shards"]:
        index["shards"].append(SHARD)
    for name in ("comparison.json", "tables.bin"):
        index["evidence_sha256"][R.REL + "/" + name] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    path.write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    print("registered", len(windows), "jump tables,", at, "bytes")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", help="path prefix given to run.sh")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()
    files = [HERE / n for n in ("comparison.json", "bodies.bin", "tables.bin")]
    if args.build:
        doc, blob = units["collect"](args.build)
        built = [(json.dumps(doc, separators=(",", ":")) + "\n").encode(), blob]
        built.append(b"".join(tables(json.loads(built[0])).values()))
        if args.write:
            for path, raw in zip(files, built):
                path.write_bytes(raw)
        assert [path.read_bytes() for path in files] == built
    doc = json.loads(files[0].read_text(encoding="utf-8"))
    units["check"](doc, files[1].read_bytes())
    check_tables(doc, files[2].read_bytes())
    if args.register:
        register(doc)


if __name__ == "__main__":
    main()
