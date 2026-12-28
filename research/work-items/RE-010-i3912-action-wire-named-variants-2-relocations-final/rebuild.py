#!/usr/bin/env python3
"""Give 25 readers of perp, vote and SetBole operations a compiled body with the type and variant names of #115, then fill the fields (#3912).

Usage: rebuild.py --select | --write | --check | --self-test | --apply | --texts, as in
RE-010-i3912-action-wire-named-variants-relocations-final/rebuild.py, whose code this uses on the bodies of this packet.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import renamed  # noqa: E402

first = renamed.load("rebuild")
engine, ROOT, REL = first.engine, first.ROOT, "research/work-items/" + HERE.name
first.REL = REL
RECORDS = first.RECORDS = json.loads((HERE / "bodies.json").read_text(encoding="utf-8"))["records"]
template = next(iter(first.ROWS.values()))
first.ROWS = {hex(r["start"]): {
    "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": r["source_offset"], "length": r["end"] - r["start"],
               "body_sha256": r["source_body_sha256"]},
    "source_kind": template["source_kind"].split("(")[0] + "(%s)" % r["build"] + template["source_kind"].split(")")[1],
    "evidence": REL + "/bodies.json",
    "relocations": {"path": REL + "/bodies.json", "pointer": ["records", i, "relocations"]}} for i, r in enumerate(RECORDS)}
select, texts = first.select, first.texts

if __name__ == "__main__":
    if sys.argv[1:] == ["--select"]:
        select()
    elif sys.argv[1:] == ["--texts"]:
        texts()
    else:
        if sys.argv[1:] == ["--apply"]:
            first.install()
        engine.main(packet=HERE)
