#!/usr/bin/env python3
"""Decoder windows of fee and builder records, compiled with the type names of node #115 (issue 3913).

Usage: census.py --objects DIR | --check | --apply
The comparison is census.py of RE-004-i3913-fees-right-locations. Here a format template may also start with a literal, and --check refuses other names.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
sys.dont_write_bytecode = True
import importlib.util  # noqa: E402

spec = importlib.util.spec_from_file_location("fees_right_locations", ROOT / "research/work-items/RE-004-i3913-fees-right-locations/census.py")
locations = importlib.util.module_from_spec(spec)
spec.loader.exec_module(locations)
base, engine, need = locations.base, locations.engine, locations.need
base.HERE = HERE
text_at_, replaced_ = base.Object.text_at, base.replaced


def text_at(self, index, at):
    """As before; a format template that starts with a literal also ends at its own zero byte, not with the merged section."""
    out = text_at_(self, index, at)
    raw = bytes.fromhex(out.get("data_hex", ""))
    if locations.template(raw):
        out["data_hex"] = raw[:locations.template(raw)].hex()
    return out


def replaced(w, records, rel):
    return {**replaced_(w, records, rel), "source_kind": "rustc 1.95.0 harness with the type names of #115 and serde_json 1.0.152"}


base.Object.text_at, base.replaced = text_at, replaced


def apply():
    """The shared apply() edits shards only; some of these rows stand in the index itself."""
    rel, own = "research/work-items/" + HERE.name, base.own_records()
    need(HERE == (ROOT / rel).resolve(), "apply only from " + rel)
    path = ROOT / engine.INDEX
    text = path.read_text(encoding="utf-8")
    index, inline = json.loads(text), set()
    for i, w in enumerate(index["windows"]):
        if w["target"] == "node115" and w["start"] in own:
            inline.add(w["start"])
            if not w["source"]["path"].startswith(rel + "/"):
                index["windows"][i] = replaced(w, own, rel)
    lines = text.split("\n")
    indent = len(lines[1]) - len(lines[1].lstrip()) if len(lines) > 2 else None
    path.write_text(json.dumps(index, ensure_ascii=text.isascii(), **(dict(indent=indent) if indent else dict(separators=(",", ":")))) + "\n" * text.endswith("\n"), encoding="utf-8")
    base.own_records = lambda: {k: v for k, v in own.items() if k not in inline}
    base.apply()
    print("registry: %d rows in the index itself" % len(inline))


def texts(x):
    """The compiled texts that a field reaches, as (container, key) pairs."""
    if "data_hex" in x:
        yield x, "data_hex"
    for w in x.get("words", []):
        if "bytes" in w:
            yield w, "bytes"


def check():
    base.check()
    image, named = engine.Image(), 0
    for r in json.loads((HERE / "records.json").read_text(encoding="utf-8"))["records"]:
        for i, x in enumerate(r["relocations"]):
            for n, (_, key) in enumerate(texts(x)):
                bad = json.loads(json.dumps(x))
                place = list(texts(bad))[n][0]
                if len(place[key]) < 6:
                    continue
                place[key] = place[key][:-4] + "%02x" % (int(place[key][-4:-2], 16) ^ 1) + place[key][-2:]
                need(base.contents(image, r["start"], [bad])[1] == 1, "another name passes")
                named += 1
    print("%d compiled texts with another letter refused" % named)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--objects"]:
        base.collect(Path(sys.argv[2]))
        check()
    elif sys.argv[1:] == ["--apply"]:
        apply()
    else:
        need(sys.argv[1:] == ["--check"], __doc__)
        check()
