#!/usr/bin/env python3
"""Fill and audit the relocation fields of the fees functions that main registers under another owner or a library tag (#3913).

Usage: rebuild.py --select | --check | --self-test | --write | --apply | --content [--write]
The placement code is in RE-001-node115-relocation-engine/engine.py. --content looks at what #115 has at the ends of
the read fields and at the source of each body (content.json).
"""
import json
import re
import struct
import subprocess
import sys
from collections import Counter
from functools import lru_cache
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
sys.path.insert(0, str(next(p for p in (HERE.parent, ROOT / "research/work-items") if (p / "RE-001-node115-relocation-engine").is_dir())
                       / "RE-001-node115-relocation-engine"))
import engine  # noqa: E402

FORMATTER = {"}", " }", "(\n", ")", ",\n", "(", ",", ": ", " { ", " {\n", "[", "]", ", "}
LIBRARY = {"internal error: entered unreachable code", "failed to fill whole buffer", "called `Result::unwrap()` on an `Err` value",
           "MapAccess::next_value called before next_key", "1 element in sequence", "a boolean", "field identifier", "\n",
           "assertion failed: index <= self.range.len()", "`NaiveDate + TimeDelta` overflowed", "`NaiveDate - TimeDelta` overflowed"}


@lru_cache(None)
def words(packet, suffixes):
    """The text and the identifiers of one packet's own files."""
    text = ""
    names = subprocess.run(["git", "ls-files", "research/work-items/" + packet], cwd=ROOT, capture_output=True, text=True, check=True)
    for name in names.stdout.split():
        if name.endswith(suffixes):
            text += "\n" + (ROOT / name).read_text(errors="replace", encoding="utf-8")
    ids = set(re.findall(r"\w+", text))
    return text, ids | {re.sub("_(.)", lambda m: m[1].upper(), i) for i in ids}


@lru_cache(None)
def named(packet):
    """Packets with Rust source that a packet's own files name: many censuses borrow the harness of another packet."""
    text = words(packet, (".md", ".py", ".json", ".sh"))[0]
    return [p for p in sorted(set(re.findall(r"RE-\d{3}-[\w-]*\w", text)) - {packet}) if words(p, (".rs",))[0]]


def verdict(packet, text):
    """How the sources of the packet that compiled a body account for a text the body points to."""
    if text in FORMATTER:
        return "core formatter"
    if text in LIBRARY or re.fullmatch(r"field index 0 <= i < \d+", text):
        return "library or serde derive message"
    word = re.sub(r" with \d+ elements?$", "", text)
    word = word.split(" ")[-1] if re.match(r"(tuple |unit )?(struct|enum) ", word) else word
    source, ids = words(packet, (".rs", ".py", ".sh", ".patch"))
    if '"%s"' % text in source:
        return "text in the source"
    if word in ids:
        return "name in the source"
    if len(word) >= 8 and any(word in i for i in ids):
        return "part of a merged text"
    if word in words(packet, ("records.json", "census.json"))[1]:
        return "name in the packet's record"
    if any('"%s"' % text in words(p, (".rs",))[0] or word in words(p, (".rs",))[1] for p in named(packet)):
        return "in the source of a packet that it names"
    return "not in the packet"


def pointed(image, va):
    """The text or Location at an address that a read field reaches, or None."""
    section = image.section(va)
    if section != ".data.rel.ro":
        return None
    at, words_, method = image.relative(va), struct.unpack("<QQ", image.read(va, 16)), image.relative(va + 24)
    if at is None and method is not None and image.section(method) == ".text":  # a vtable: the text its first method writes
        code = image.read(method, 32)
        lea, size = re.search(rb"\x48\x8d\x35(....)", code, re.S), re.search(rb"\xba(..\0\0)", code, re.S)
        if lea and size:
            end = method + lea.end() + struct.unpack("<i", lea[1])[0]
            size = struct.unpack("<I", size[1])[0]
            if image.section(end) == ".rodata" and size < 200:
                return ["visitor", image.read(end, size).decode()]
    if at is None or image.section(at) != ".rodata" or not 0 < words_[1] < 4096:
        return None
    raw = image.read(at, words_[1])
    try:
        text = raw.decode()
    except UnicodeDecodeError:
        return None
    if re.fullmatch(r"\S+\.rs", text):
        return ["Location", "%s:%d:%d" % ((text,) + struct.unpack("<II", image.read(va + 16, 8)))]
    return ["object", text]


def content(write):
    image = engine.Image()
    origins = json.loads((HERE / "origins.json").read_text(encoding="utf-8"))
    known = json.loads((HERE / "texts.json").read_text(encoding="utf-8"))
    rows = []
    for r in json.loads((HERE / "comparison.json").read_text(encoding="utf-8"))["records"]:
        origin = origins.get(hex(r["start"]))
        for off, _, _, va, _, section, basis, note in r["fields"]:
            if basis != "read" or section not in (".rodata", ".data.rel.ro"):
                continue
            size = known.get(hex(r["start"]), {}).get(str(off))
            got = ["text", image.read(va, size).decode()] if size else pointed(image, va)
            if got is None:
                continue
            if got[0] == "Location":
                path = got[1]
                how = "library" if path.startswith(("/rustc/", "/home/")) else "Location of another build"
            else:
                how = verdict(origin, got[1])
            rows.append([r["start"], off, *got, how, note])
    text = json.dumps({"fields": rows}, indent=0, ensure_ascii=False).replace(",\n\"", ", \"").replace(",\n", ", ").replace("], [", "],\n[") + "\n"
    path = HERE / "content.json"
    if write:
        path.write_text(text, encoding="utf-8")
    else:
        engine.need(path.read_text(encoding="utf-8") == text, "content.json is not what #115 and the sources give")
    count = Counter((kind, how) for _, _, kind, _, how, _ in rows)
    print(json.dumps({"%s: %s" % k: v for k, v in sorted(count.items())}, indent=1))
    places = Counter(re.sub(r"^/rustc/\w+/library/|^/home/ubuntu/hl/code_Mainnet/z_vendor/", "", t) for _, _, k, t, _, _ in rows if k == "Location")
    print(json.dumps(dict(sorted(places.items())), indent=1))
    return rows


def select():
    """The engine's selection over the rows of windows.json, whatever owner or tag they have. The rows keep both."""
    starts, shards = {int(a, 16) for a in json.loads((HERE / "windows.json").read_text(encoding="utf-8"))}, engine.shards

    def chosen():
        for path, doc in shards():
            for w in doc.get("windows", []):
                if w["target"] == "node115":
                    w["component"] = "listed" if w["start"] in starts else "other"
                    if w["start"] in starts:
                        w.pop("dependency", None)
            yield path, doc
    engine.shards = chosen
    engine.select(HERE, "listed", 3913, 0, 1 << 63, None, None)


if __name__ == "__main__":
    if sys.argv[1:] == ["--select"]:
        sys.exit(select())
    if sys.argv[1:2] == ["--content"]:
        content(sys.argv[2:] == ["--write"])
    else:
        engine.main(packet=HERE)
