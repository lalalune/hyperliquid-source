"""Static replay of the archive line and rolling writer placements on #115."""
from functools import lru_cache
import json
import struct

from roles import FIELDS, HERE, WINDOWS, WORK, p, q, r, require
from sites import assignments, paths

OLD = WORK / "RE-001-node115-alt-line-writer-placements"


def encode(doc):
    return (json.dumps(doc, indent=2)+"\n").encode()


@lru_cache(None)
def earlier():
    doc = json.loads((OLD / "records.json").read_bytes())
    require(doc["target_sha256"] == r.SHA, "earlier release")
    return {row["start"]:row for row in doc["records"]}, (OLD / "linked-code.bin").read_bytes()


def preserve(a, raw, fields):
    by_addr, data = earlier()
    old = by_addr[a]
    require(r.sha(raw) == old["prior_body_sha256"], "unplaced compiler digest")
    require(old["end"] == a+len(raw) and old["target_body_sha256"] == r.sha(r.body(a)), "target extent")
    off = old["source_offset"]
    previous = data[off:off+len(raw)]
    require(r.sha(previous) == old["source_body_sha256"], "preserved source")
    placed = bytearray(raw)
    fixed = {f["offset"]:f["destination"] for f in old["placements"]}
    open_fields = {f["offset"]:f for f in old["relocations"]}
    require(len(fixed)+len(open_fields) == len(fields) and not set(fixed)&set(open_fields), "partition")
    changes = []
    for f in fields:
        position = f["offset"]
        if position in fixed:
            target = fixed.pop(position)
            require(target == f["destination"], "known address")
            struct.pack_into("<i",placed,position,target-a-position-4)
        else:
            source = open_fields.pop(position)
            require(all(source[k] == f[k] for k in ("kind","offset","addend")), "earlier relocation")
            changes.append(f)
    require(not fixed and not open_fields and previous == placed, "all previous placements")
    before = p.compare(previous, r.body(a), changes)
    require(before["relocation_qualified"] and not before["raw_equal"], "earlier byte count")
    return dict(start=a, end=old["end"], target_body_sha256=old["target_body_sha256"],
                source_body_sha256=r.sha(previous), comparison=before, relocations=changes)


def check_section(a, raw, row):
    require((row["start"],row["end"]) == (a, a+len(raw)), "bounds")
    target = r.body(a)
    fields = row["relocations"]
    require(q.place(raw,a,fields) == target, "complete placement")
    require(row["comparison"] == p.compare(raw,target,fields), "raw comparison")
    require(row["source_body_sha256"] == r.sha(raw) and row["target_body_sha256"] == r.sha(target), "digests")
    frame = q.stream.target().frame(a)
    values = dict(cie=frame["cie"].hex(), cfa=frame["cfa"].hex(), personality=frame["personality"],
                  table=(frame["lsda"] or b"").hex(), sites=frame["sites"] or [])
    require(all(encode(row[k]) == encode(v) for k,v in values.items()), "unwind identity")


def core(results):
    packed, offsets, rows, bindings = bytearray(), {}, [], []
    for a,(raw,item) in sorted(results.items()):
        check_section(a, raw, item)
        if raw not in offsets:
            offsets[raw] = len(packed)
            packed.extend(raw)
        rows.append(dict(source_offset=offsets[raw], **item))
        if a in WINDOWS:
            bindings.append(preserve(a, raw, item["relocations"]))
    require({w["start"] for w in bindings} == WINDOWS, "nine existing windows")
    return bytes(packed), dict(records=rows, writers=bindings, anchors=paths(), census=assignments(results))


def graph(digests):
    require(digests.keys() == FIELDS.keys(), "support set")
    return [[a,len(r.body(a)),len(q.offsets(a)),digests[a],r.sha(r.body(a))] for a in sorted(digests)]


def assemble(results, outputs, controls):
    selected, full, outside = results
    binary, doc = core(selected)
    files = {k:dict(bytes=len(v), rows=v.count(b"\n"), sha256=r.sha(v)) for k,v in outputs.items()}
    bounds = [dict(start=a, lengths=outside[a], target=len(r.body(a))) for a in sorted(outside)]
    return binary, encode(dict(sha256=r.SHA, **doc, graph=graph(full), outside=bounds, files=files,
                               controls=controls))


def static():
    doc = json.loads((HERE / "records.json").read_bytes())
    code = (HERE / "bodies.bin").read_bytes()
    require(doc["sha256"] == r.SHA, "target")
    sections = {}
    for row in doc["records"]:
        a, pos = row["start"], row["source_offset"]
        raw = code[pos:pos+row["end"]-a]
        sections[a] = raw, {k:v for k,v in row.items() if k != "source_offset"}
    packed, data = core(sections)
    require(packed == code, "all source bytes")
    require(all(encode(v) == encode(doc[k]) for k,v in data.items()), "replay")
    full = {a:digest for a,_,_,digest,_ in doc["graph"]}
    require(graph(full) == doc["graph"] and all(full[a] == r.sha(b) for a,(b,_) in sections.items()),
            "placement graph")
    return doc


if __name__ == "__main__":
    doc = static()
    print("retained windows",len(doc["writers"]),"source sections",len(doc["records"]),
          "anchor calls",len(doc["anchors"]))
