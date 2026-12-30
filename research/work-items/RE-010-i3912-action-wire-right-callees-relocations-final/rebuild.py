#!/usr/bin/env python3
"""Give two action-wire windows the compiled body whose callees or texts are those of #115, then fill the fields (#3912).

Usage: rebuild.py --select | --write | --check | --self-test | --apply | --proof. The placement code is in
RE-001-node115-relocation-engine/engine.py, the change of the body in RE-010-i3912-action-wire-named-copies-relocations-final/rebuild.py.
--proof compares the filled fields with what the packets recorded from the compiled objects.
"""
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
spec = importlib.util.spec_from_file_location(
    "named_copies", ROOT / "research/work-items/RE-010-i3912-action-wire-named-copies-relocations-final/rebuild.py")
copies = importlib.util.module_from_spec(spec)
spec.loader.exec_module(copies)
copies.HERE, copies.ROWS = HERE, json.loads((HERE / "rows.json").read_text(encoding="utf-8"))
engine = copies.engine


def record(start):
    row = copies.ROWS[hex(start)]
    return json.loads((ROOT / row["evidence"]).read_text(encoding="utf-8"))["records"][row["relocations"]["pointer"][1]]


def proof(show=print, record=record):
    """Fields that the compiled object explains: a callee with its size and hash, or a text."""
    image, count = engine.Image(), 0
    for r in json.loads((HERE / "comparison.json").read_text(encoding="utf-8"))["records"]:
        ends, rec = {f[0]: f[3] for f in r["fields"]}, record(r["start"])
        for ref in rec.get("references", []):
            callee, va = ref["direct"], ends[ref["offset"]]
            engine.need(int(ref["prediction"], 16) == va, "%#x+%d: predicted %s, #115 %#x" % (r["start"], ref["offset"], ref["prediction"], va))
            n = callee["target_bytes"]
            engine.need(callee["comparison"] == "body and explicit data" and callee["source_bytes"] == n
                        and engine.sha(image.read(va, n)) == callee["target_sha256"],
                        "%#x+%d: the compiled callee is not the one of #115" % (r["start"], ref["offset"]))
            show("%#x+%d %#x compiled callee equal, %d B" % (r["start"], ref["offset"], va, n))
            count += 1
        for text, off in zip(rec.get("rodata_anchors", []), (20, 104)):
            engine.need(image.read(ends[off], len(text)) == text.encode(), "%#x+%d: the compiled body has %r, #115 does not" % (r["start"], off, text))
            show("%#x+%d %r" % (r["start"], off, text))
            count += 1
    return count


if __name__ == "__main__":
    if sys.argv[1:] == ["--select"]:
        copies.select()
    elif sys.argv[1:] == ["--proof"]:
        proof()
    else:
        if sys.argv[1:] == ["--apply"]:
            copies.install()
        engine.main(packet=HERE)
