#!/usr/bin/env python3
"""Fill and audit the last relocation fields of the transport windows (#3911).

Usage: rebuild.py --check | --self-test | --write | --apply | --addends | --blind [DIR]. The code is in RE-001-node115-relocation-engine/engine.py.
"""
import json
import struct
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-001-node115-relocation-engine"))
import engine  # noqa: E402


def addends():
    """Fields that seem to miss every function start when the destination is computed as field - addend + value.

    That formula gives the relocation's symbol. For a section symbol the addend holds the offset of the function, and a
    TLS field holds no address at all; the operand itself is decoded by the engine.
    """
    image, count = engine.Image(), Counter()
    rows = {r["id"]: r for r in json.loads((HERE / "previous.json").read_text(encoding="utf-8"))["windows"]}
    for r in json.loads((HERE / "comparison.json").read_text(encoding="utf-8"))["records"]:
        for x in engine.Files().fields(rows[r["id"]]["relocations"])[0]:
            at = r["start"] + x["offset"]
            naive = at - x["addend"] + struct.unpack("<i", image.read(at, 4))[0]
            section = image.section(naive)
            if section is not None and (section != ".text" or naive in image.starts):
                continue
            field = next((f for f in r["fields"] if f[0] == x["offset"]), None)
            count["%s, %s, reaches %s" % (engine.KIND_NAMES[engine.kind_of(x)], "addend -4" if x["addend"] == -4 else "other addend",
                                          field[5] if field else "open: " + dict(r["open"])[x["offset"]].split(":")[0])] += 1
    print(json.dumps({"fields": sum(count.values()), **dict(sorted(count.items()))}, indent=1))


def blind(base):
    """Fields that waves 7 and 8 of RE-006-node115-transport-4of4-dec24 placed without reading the windows."""
    image, count = engine.Image(), Counter()
    mine = {r["start"]: r for r in json.loads((HERE / "comparison.json").read_text(encoding="utf-8"))["records"]}
    for wave in (7, 8):
        for r in json.loads((base / ("RE-006-node115-transport-4of4-dec24-raw-equal-wave%d" % wave) / "records.json").read_text(encoding="utf-8")):
            start, body = int(r["start"], 16), bytearray.fromhex(r["body"])
            for x in r["fields"]:
                at = start + x["offset"]
                body[x["offset"]:x["offset"] + 4] = struct.pack("<i", x["value"] - at)
            engine.need(bytes(body) == image.read(start, r["bytes"]), r["start"] + ": blind placement differs from #115")
            here = mine.get(start)
            state = "not selected here" if here is None else "filled here" if here["fields"] else "refuted here"
            count["windows equal to #115, " + state] += 1
            if state == "filled here":
                offsets = {x["offset"] for x in r["fields"]}
                for f in here["fields"]:
                    count["fields filled here, %s, %s" % ("predicted" if f[6] != "read" else "read", "placed blindly too"
                                                         if f[0] in offsets else "not in the wave's record")] += 1
    print(json.dumps(dict(sorted(count.items())), indent=1))


if __name__ == "__main__":
    if sys.argv[1:] == ["--addends"]:
        addends()
    elif sys.argv[1:2] == ["--blind"]:
        blind(Path(sys.argv[2]) if sys.argv[2:] else HERE.parent)
    else:
        engine.main(packet=HERE)
