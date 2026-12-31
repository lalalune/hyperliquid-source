#!/usr/bin/env python3
"""What the compiled operands of the 46 fields of RE-004-node115-agy-fees-relocation-fields refer to; that packet only says where the fields point.

  fields46.py --write    make fields46.tsv from the committed packets named below
  fields46.py --check    the committed table is what the packets give, and every constant in it has the bytes of #115
No field is judged here again: the table names the operand, the compiled content and the packet with the build. Reads #115 as data.
"""
import collections
import json
from pathlib import Path
import struct
import sys

from capture import engine

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
WORK = ROOT / "research/work-items"
AGY, NAMES, PLACED, TABLES = ("RE-004-node115-agy-fees-relocation-fields", "RE-004-i3913-fees-more-names", "RE-004-i3913-fees-more-names-relocations-final",
                              "RE-015-i3921-functions-r3d-115")
COLUMNS = ("window", "field", "destination", "compiled operand", "compiled content", "result", "packet")
OPEN = {0x3674670: "no body from an unedited library yet; bind:fees (RE-004-i3913-fees-more-names) works on it"}


def load(name):
    return json.loads((WORK / name).read_text())


def content(words):
    out = []
    for w in words:
        out.append(json.dumps(bytes.fromhex(w["bytes"]).decode(), sort_keys=True) if "bytes" in w else str(w.get("value", w.get("role"))))
    return ", ".join(out)


def rows():
    image = engine.Image()  # checks the digest of the node
    read = image.read
    names = {r["start"]: {f["offset"]: f for f in r["relocations"]} for r in load(NAMES + "/records.json")["records"]}
    placed = {r["start"]: {f[0]: f for f in r["fields"]} for r in load(PLACED + "/comparison.json")["records"]}
    basis = {r["symbol"]: r["basis"] for r in load(TABLES + "/records.json")["referents"]}
    tables = {int(m["address"], 16): {f["offset"]: f for f in m["fields"]} for m in load(TABLES + "/records.json")["models"]}
    mine = {int(f["address"], 16): f for f in json.loads((HERE / "rows.json").read_text())["functions"]}
    for r in load(AGY + "/records.json")["records"]:
        a = r["start"]
        for f in r["fields"]:
            off, dest = f["offset"], int(f["destination"], 16)
            if a in names:
                n, p = names[a][off], placed[a][off]
                if p[3] != dest:
                    raise SystemExit("%#x+%d: another destination" % (a, off))
                text, size = bytes.fromhex(n["words"][0]["bytes"]), n["words"][1]["value"]
                same = struct.unpack("<Q", read(dest + 8, 8))[0] == size == len(text) and read(image.relative(dest), size) == text
                yield a, off, dest, "constant", content(n["words"]), "equal" if same else "NOT EQUAL", NAMES
            elif a in mine:
                got = next(x for x in mine[a]["fields"] if x[0] == off)
                if int(got[4], 16) != dest:
                    raise SystemExit("%#x+%d: another destination" % (a, off))
                yield a, off, dest, got[2], "see instances.json, record of this window", got[5], HERE.name
            elif a in tables:
                n = tables[a][off]
                if int(n.get("slot", n["target"]), 16) != dest:
                    raise SystemExit("%#x+%d: another destination" % (a, off))
                if "data" in n:
                    same = read(dest, len(n["data"]) // 2).hex() == n["data"]
                    yield a, off, dest, "constant " + n["symbol"], n["data"], "equal" if same else "NOT EQUAL", TABLES
                else:
                    yield a, off, dest, n["symbol"], "", {"equal body": "equal body"}.get(basis[n["symbol"]], "name only"), TABLES
            else:
                yield a, off, dest, "", OPEN[a], "open", ""


def table():
    out = ["\t".join(COLUMNS)] + ["\t".join(("%#x" % a, str(off), "%#x" % dest, *rest)) for a, off, dest, *rest in rows()]
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    if sys.argv[1:] not in (["--write"], ["--check"]):
        sys.exit(__doc__)
    text = table()
    if sys.argv[1] == "--write":
        (HERE / "fields46.tsv").write_text(text)
    done = collections.Counter((x.split("\t")[6] or "open", x.split("\t")[5]) for x in text.splitlines()[1:])
    if (HERE / "fields46.tsv").read_text() != text or sum(done.values()) != 46 or any(k[1] == "NOT EQUAL" for k in done):
        sys.exit("fields46.tsv is not what the packets give, or a constant differs: %s" % done)
    print("46 fields:", "; ".join("%d %s (%s)" % (n, k[1], k[0]) for k, n in sorted(done.items())))
