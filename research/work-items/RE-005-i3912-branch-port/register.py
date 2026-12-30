#!/usr/bin/env python3
"""Registry rows of this packet. --apply writes them; without it the live rows are compared.

New functions go to research/byte-windows/aw-branch-port-3912.json. The two functions that already had an
unequal candidate keep their row, with the old one under prior_candidate. Data objects go to
research/data-windows/aw-branch-port-3912-data.json, except those another shard already holds.
"""
import hashlib
import json
import sys

from place import HERE, NODE, ROOT, SHA256, digest, require

PACKET = HERE.relative_to(ROOT).as_posix()
CODE, DATA = "research/byte-windows.json", "research/data-windows.json"
SHARD = "research/byte-windows/aw-branch-port-3912.json"
DATA_SHARD = "research/data-windows/aw-branch-port-3912-data.json"
KEEP = ("id", "target", "component", "dependency", "start", "end", "target_body_sha256")


def rows():
    specs = json.loads((HERE / "specs.json").read_text(encoding="utf-8"))["windows"]
    records = json.loads((HERE / "records.json").read_text(encoding="utf-8"))["records"]
    out = []
    for spec, record in zip(specs, records):
        require(spec["start"] == record["start"], "record order")
        row = dict(id=spec.get("replaces", f"node115-aw-branch-port-{spec['start']:x}"), target="node115",
                   component=spec["component"])
        if "dependency" in spec:
            row["dependency"] = spec["dependency"]
        row.update(
            start=spec["start"], end=spec["end"], label=spec["label"],
            target_body_sha256=spec["target_body_sha256"],
            source=dict(path=PACKET + "/placed.bin", encoding="binary", offset=record["placed_offset"],
                        length=record["bytes"], body_sha256=record["placed_body_sha256"]),
            source_kind=spec["source_kind"] + f"; {len(record['fields'])} relocation fields filled with the "
                        "destinations read from node #115",
            boundary_basis=spec["boundary_basis"], evidence=PACKET + "/records.json")
        out.append((spec, row))
    return out


def data_rows():
    blob = (HERE / "data.bin").read_bytes()
    for item in json.loads((HERE / "data.json").read_text(encoding="utf-8")):
        body = blob[item["offset"]:item["offset"] + item["size"]]
        reader = item["readers"][0]
        yield dict(
            id=f"node115-aw-branch-port-data-{item['address']:x}", target="node115", component=COMPONENT[reader["function"]],
            section=item["section"], address=item["address"], size=item["size"],
            label=f"{item['kind']} read by {reader['function']:#x} at +{reader['offset']:#x}",
            target_body_sha256=digest(body), source_kind="Compiled object of " + item["source"].split("/")[2],
            source=dict(path=PACKET + "/data.bin", encoding="binary", offset=item["offset"], length=item["size"],
                        body_sha256=digest(body)),
            boundary_basis="Complete compiled constant or all compiled cells of the table; address from the placed operand",
            evidence=PACKET + "/data.json", relocations=None)


COMPONENT = {s["start"]: s["component"] for s in json.loads((HERE / "specs.json").read_text(encoding="utf-8"))["windows"]}


def load(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


def compact(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False) + "\n"


def pins(names):
    return {f"{PACKET}/{n}": hashlib.sha256((HERE / n).read_bytes()).hexdigest() for n in names}


def windows(index, key):
    """(shard path or None, row) of every live row."""
    for row in index.get(key, []):
        yield None, row
    for path in index["shards"]:
        if path in (SHARD, DATA_SHARD):
            continue
        document = load(path)
        for row in document.get(key) or (document.get("windows", []) if key == "data_windows" else []):
            yield path, row


def apply():
    code, data = load(CODE), load(DATA)
    wanted = rows()
    spans = sorted((row["start"], row["end"]) for _, row in wanted)
    replace = {row["id"]: row for spec, row in wanted if "replaces" in spec}
    object_rows = {spec["replaces"]: spec["object_row"] for spec, _ in wanted if "replaces" in spec}
    touched, skipped = {}, set()
    for path, live in list(windows(code, "windows")):
        if live["target"] != "node115":
            continue
        if live["id"] in replace:
            row = replace.pop(live["id"])
            require(path is not None and all(live.get(k) == row.get(k) for k in KEEP), live["id"] + ": live row changed")
            document = touched.setdefault(path, load(path))
            at, = [i for i, w in enumerate(document["windows"]) if w["id"] == live["id"]]
            # Newest first: placed body, unplaced compiler body, the unequal candidate it replaced.
            objects_row = {**object_rows[live["id"]], "prior_candidate": document["windows"][at]}
            document["windows"][at] = {**row, "prior_candidate": objects_row}
            continue
        for start, end in spans:
            if live["start"] < end and start < live["end"]:
                require((live["start"], live["end"]) == (start, end), live["id"] + ": partial overlap")
                skipped.add(start)
    require(not replace, "replaced rows not found: " + ", ".join(replace))
    require(not skipped, "already registered: " + ", ".join(map(hex, sorted(skipped))))
    new = [row for spec, row in wanted if "replaces" not in spec]
    held = [(r["address"], r["address"] + r["size"]) for _, r in windows(data, "data_windows") if r["target"] == "node115"]
    objects = []
    for row in data_rows():
        start, end = row["address"], row["address"] + row["size"]
        if not any(a < end and start < b for a, b in held):
            objects.append(row)
    code["evidence_sha256"].update(pins(("placed.bin", "records.json")))
    for row in object_rows.values():
        for path in (row["source"]["path"], row["evidence"], row["relocations"]["path"]):
            code["evidence_sha256"][path] = digest((ROOT / path).read_bytes())
    data["evidence_sha256"].update(pins(("data.bin", "data.json")))
    for index, shard in ((code, SHARD), (data, DATA_SHARD)):
        if shard not in index["shards"]:
            index["shards"].append(shard)
    for path, document in touched.items():
        (ROOT / path).write_text(compact(document), encoding="utf-8")
    (ROOT / SHARD).write_text(compact(dict(schema_version=1, windows=new)), encoding="utf-8")
    (ROOT / DATA_SHARD).write_text(compact(dict(schema_version=1, windows=[], data_windows=objects)), encoding="utf-8")
    (ROOT / CODE).write_text(compact(code), encoding="utf-8")
    (ROOT / DATA).write_text(json.dumps(data, indent=2, separators=(",", ": ")) + "\n", encoding="utf-8")
    print(f"{len(new)} new windows, {len(touched)} replaced, {len(objects)} data windows")


def check():
    require(digest(NODE.read_bytes()) == SHA256, "another node binary")
    live = {row["id"]: row for row in load(SHARD)["windows"]}
    wanted = rows()
    for spec, row in wanted:
        if "replaces" not in spec:
            require(live.pop(row["id"], None) == row, row["id"] + ": registry row differs")
    require(not live, "extra rows in the shard")
    live = {row["id"]: row for _, row in windows(load(CODE), "windows")}
    for spec, row in wanted:
        if "replaces" in spec:
            chain = live[row["id"]]
            while chain["source"] != row["source"]:
                require("prior_candidate" in chain, row["id"] + ": the placed body left the registry")
                chain = chain["prior_candidate"]
            require(chain["prior_candidate"]["source"] == spec["object_row"]["source"], "unplaced body in the chain")
    stored = {row["id"]: row for row in data_rows()}
    shard = load(DATA_SHARD)["data_windows"]
    require(all(stored.get(row["id"]) == row for row in shard), "data row differs")
    print(f"{len(wanted)} function rows and {len(shard)} data rows agree with the packet")


if __name__ == "__main__":
    require(sys.argv[1:] in ([], ["--check"], ["--apply"]), __doc__)
    apply() if sys.argv[1:] == ["--apply"] else check()
