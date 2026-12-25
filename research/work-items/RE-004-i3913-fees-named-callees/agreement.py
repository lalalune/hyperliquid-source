#!/usr/bin/env python3
"""Do other functions of node #115 call the same address by the same compiled name? (issue 3913)

Usage: agreement.py --write | --check | --self-test
Input: the fields of the two fees relocation packets that were only read from #115 and that only their type supports. If the evidence of such
a field names its callee, another registered function whose evidence names the same compiled function is a witness: its own operand in #115
gives an address too. --write searches the registry, --check needs only agreement.json, the evidence files it names and #115.
"""
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "research/byte-windows.json").is_file())
W = ROOT / "research/work-items"
sys.path.insert(0, str(W / "RE-001-node115-relocation-engine"))
import engine  # noqa: E402

PACKETS = ("RE-004-i3913-fees-relocations-final", "RE-004-i3913-fees-tagged-relocations-final")
need = engine.need


def unsupported(files):
    """(packet, window start, offset, #115 destination, names) of every read field without other support."""
    for packet in PACKETS:
        rows = {w["id"]: w for w in json.loads((W / packet / "previous.json").read_text())["windows"]}
        for r in json.loads((W / packet / "comparison.json").read_text())["records"]:
            names = engine.field_names(files, rows[r["id"]])[0]
            for name, offsets in rows[r["id"]].get("shared_names", {}).items():
                for off in offsets:
                    names[off].add(name)
            for off, _, _, _, final, _, basis, note in r["fields"]:
                if basis == "read" and note is None:
                    yield packet, r["start"], off, final, sorted(names.get(off, ()))


def witness(files, image, path, pointer, index, start, end, name):
    """The #115 address that another function reaches at the field its evidence records under this name."""
    x = engine.follow(files.json(path), pointer)[index]
    need(engine.symbol_key(x.get("symbol")) == name, "the witness has another name")
    return engine.peer_final(image, start, end, x)


def verdict(image, start, final, other_start, other_end, reached):
    size = image.starts[start]
    if reached is None or other_start == start or other_end - other_start == size:
        return None
    if reached == final:
        return "same address"
    return "equal code" if reached in image.copies(final) else "other code"


ORDER = ("same address", "equal code", "other code")


def search():
    files, image = engine.Files(), engine.Image()
    fields, count, by_path, seen = [], Counter(), defaultdict(list), defaultdict(list)
    for item in unsupported(files):
        count["without support"] += 1
        count["with a recorded name"] += bool(item[4])
        fields.append(item)
    wanted = {n for item in fields for n in item[4]}
    for _, doc in engine.shards():
        for w in doc.get("windows", []):
            if w["target"] == "node115" and w.get("comparison_mode") != "extent-mismatch":
                for path, pointer in engine.refs_of(w):
                    by_path[path].append((w["start"], w["end"], list(pointer)))
    for path in sorted(by_path):
        if not path.endswith(".json"):
            continue
        doc = json.loads((ROOT / path).read_text())
        for start, end, pointer in sorted(by_path[path], key=repr):
            rows = engine.follow(doc, pointer)
            for i, x in enumerate(rows if isinstance(rows, list) else ()):
                name = engine.symbol_key(x.get("symbol")) if isinstance(x, dict) else None
                if name in wanted and engine.kind_of(x) in (2, 4, 9) and "relaxation" not in x:
                    seen[name].append((start, end, path, pointer, i, engine.peer_final(image, start, end, x)))
    out = []
    for packet, start, off, final, names in fields:
        best = None
        for name in names:
            for s, e, path, pointer, i, reached in seen[name]:
                how = verdict(image, start, final, s, e, reached)
                if how and (best is None or ORDER.index(how) < ORDER.index(best[5])):
                    best = [PACKETS.index(packet), start, off, final, name, how, reached, [s, e, path, pointer, i]]
        if best:
            out.append(best)
    count.update({how: sum(r[5] == how for r in out) for how in ORDER})
    return {"target_sha256": engine.SHA256, "packets": PACKETS, "count": dict(count), "fields": out}


def check(doc, image=None, files=None):
    image, files = image or engine.Image(), files or engine.Files()
    need(doc["target_sha256"] == engine.SHA256, "another target")
    known, total = {}, Counter()
    for packet, start, off, final, names in unsupported(files):
        known[PACKETS.index(packet), start, off] = final, names
        total["without support"] += 1
        total["with a recorded name"] += bool(names)
    for packet, start, off, final, name, how, reached, (s, e, path, pointer, i) in doc["fields"]:
        need((packet, start, off) in known and known[packet, start, off][0] == final and name in known[packet, start, off][1], "%#x+%d: not such a field" % (start, off))
        need(e - s == image.starts[s], "%#x: another extent" % s)
        need(witness(files, image, path, pointer, i, s, e, name) == reached, "%#x+%d: the witness reaches another address" % (start, off))
        need(verdict(image, start, final, s, e, reached) == how, "%#x+%d: another verdict" % (start, off))
        total[how] += 1
    need(dict(total) == {k: v for k, v in doc["count"].items() if v}, "counts differ: %s" % dict(total))
    return total


def self_test(doc):
    """A moved destination, another name and another record of the witness must each be refused."""
    image, files, refused = engine.Image(), engine.Files(), Counter()
    for row in doc["fields"][::9]:
        packet, start, off, final, name, how, reached, (s, e, path, pointer, i) = row
        rows = engine.follow(files.json(path), pointer)
        for label, bad in (("moved destination", [packet, start, off, final, name, how, reached + 16, row[7]]),
                           ("other name", [packet, start, off, final, name + "x", how, reached, row[7]]),
                           ("other record", [packet, start, off, final, name, how, reached, [s, e, path, pointer, (i + 1) % len(rows)]])):
            if label == "other record" and engine.symbol_key(rows[(i + 1) % len(rows)].get("symbol")) == name:
                continue  # two calls of the same function in a row
            try:
                n = bad[7][4]
                got = witness(files, image, path, pointer, n, s, e, bad[4])
                need(got == bad[6] and verdict(image, start, final, s, e, got) == how, "refused")
            except ValueError:
                refused[label] += 1
                continue
            raise SystemExit("a %s passes at %#x+%d" % (label, start, off))
    return refused


if __name__ == "__main__":
    path = HERE / "agreement.json"
    if sys.argv[1:] == ["--write"]:
        doc = search()
        head = json.dumps({k: v for k, v in doc.items() if k != "fields"}, indent=1)[:-2]
        path.write_text(head + ',\n "fields": [\n' + ",\n".join(json.dumps(r) for r in doc["fields"]) + "\n]}\n")
        print(json.dumps(doc["count"], indent=1))
    elif sys.argv[1:] == ["--check"]:
        print("check passed: " + json.dumps(check(json.loads(path.read_text())), indent=1))
    else:
        need(sys.argv[1:] == ["--self-test"], __doc__)
        print("refused: " + json.dumps(self_test(json.loads(path.read_text()))))
