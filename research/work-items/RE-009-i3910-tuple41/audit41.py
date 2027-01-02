"""Post-comparison only. Keep every unchanged refs.windows result, even unrelated shapes."""
from collections import Counter
from pathlib import Path
import json
import sys

from model41 import ENTRIES, HERE, SHA, digest, encode, load, refs, require, same
from replay import verify as checker


def methods(row, role):
    group, _, what = role.partition(".")
    if what == "debug":
        return row["groups"][group]["inner"]["debug"]
    if what == "display":
        return row["methods"][group]
    if group == "description":
        return row["groups"]["message"]["outer"]["description"]
    data = row["groups"][group]
    return data["boxed"] if what == "boxed" else data[what]["type_id"]


def record(spec, prediction, label):
    role = prediction["role"]
    m = methods(spec, role)
    f = m["field"]
    same(m["sha256"], prediction["unplaced"])
    same((m["symbol"], m["section"]), (prediction["symbol"], prediction["section"]))
    dest = prediction["destination"]
    if "literal" in m:
        compiled = dict(data=m["literal"], pointers=[])
        cls = "data"
    elif "callee" in m:
        child = m["callee"]
        compiled = {k: child[k] for k in ("size", "fields", "sha256")}
        compiled.update(function=refs.plain(f["symbol"]))
        cls = "code"
    else:
        require(role.endswith(".boxed"), "unknown form")
        table = spec["groups"][role.split(".")[0]]["outer"]
        compiled = dict(data=table["raw"], pointers=sorted(map(int, table["slots"])))
        cls = "other" if label == "4" else "data"
    return dict(symbol=refs.plain(m["symbol"]), start=prediction["start"], bytes=m["size"], sha256=m["sha256"],
                fields=[{"offset": f["offset"], "kind": f["kind"], "delta": 0, "to": dest, "compiled": compiled,
                         "class": cls}])


def alternatives(target, first, extra):
    output = {}
    for label, folder in (("4", first/"main"), ("8", extra/"8")):
        earlier = load("extra.json")[label]["units"]
        same({f.name: digest(f.read_bytes()) for f in sorted(folder.glob("*.o"))}, earlier)
        rows = refs.windows(folder, target, ENTRIES, None)
        for row in rows:
            row.pop("body")
            checker.check(target, row)
        counts = Counter(map(encode, rows))
        output[label] = [dict(count=n, row=json.loads(key)) for key, n in sorted(counts.items())]
        print(label, "all", len(rows), "distinct", len(counts),
              sorted(Counter(r["fields"][0]["class"] for r in rows).items()))
    return output


def selected(target, prediction, model, label, alternatives):
    candidates = []
    for alt in alternatives[label]:
        checker.check(target, alt["row"])
        candidates.extend([alt["row"]]*alt["count"])
    same(len(candidates), 94, "complete shape set")
    result = []
    for rec in prediction["windows"]:
        row = record(model, rec, label)
        if row["fields"][0]["kind"] == 9:
            slot = prediction["arguments"]["display"][row["start"]]
            same(rec["destination"], slot["slot"])
            row["fields"][0]["to"] = slot["helper"]
        require(row in candidates, "no corresponding fresh checker output "+row["start"])
        row["harness"] = HERE.name+"/cgu"+label
        checker.check(target, row)
        result.append(row)
    return result


if __name__ == "__main__":
    target = refs.Target()
    same(digest(target.elf.data), SHA)
    first, extra, dest = map(Path, sys.argv[1:])
    result = alternatives(target, first, extra)
    dest.write_bytes(encode(result))
    print(dest.name, digest(dest.read_bytes()))
