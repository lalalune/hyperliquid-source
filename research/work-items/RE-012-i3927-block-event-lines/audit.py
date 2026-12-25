"""Reproduce the event evidence without changing any earlier writer excerpt."""
from functools import lru_cache
import json
import struct

from families import NEW, PUTS, ROLLS, WRITERS
from identify import separate
from roles import FIELDS, HERE, TABLES, p, q, r, require, role
from verify_events import targets

OLDER = HERE.parent / "RE-001-node115-alt-line-writer-placements"


def encode(doc):
    return (json.dumps(doc, indent=2)+"\n").encode()


@lru_cache(None)
def prior():
    doc = json.loads((OLDER / "records.json").read_bytes())
    require(doc["target_sha256"] == r.SHA, "earlier target")
    return {x["start"]:x for x in doc["records"]}, (OLDER / "linked-code.bin").read_bytes()


def legacy(a, raw, fields):
    records, code = prior()
    old = records[a]
    start = old["source_offset"]
    expected = code[start:start+len(raw)]
    require(r.sha(raw) == old["prior_body_sha256"], "same compiler section")
    require(r.sha(expected) == old["source_body_sha256"], "partial placement hash")
    ready = {item["offset"]:item["destination"] for item in old["placements"]}
    pending = {item["offset"]:item for item in old["relocations"]}
    require(len(ready)+len(pending) == len(fields) and not ready.keys() & pending.keys(), "partition")
    rest = []
    candidate = bytearray(raw)
    for f in fields:
        off = f["offset"]
        if off in pending:
            old_field = pending.pop(off)
            require(all(f[k] == old_field[k] for k in ("offset", "kind", "addend")), "archived operand")
            rest.append(f)
        else:
            dest = ready.pop(off)
            require(dest == f["destination"], "previous placement")
            struct.pack_into("<i", candidate, off, dest-a-off-4)
    require(not ready and not pending and candidate == expected, "unchanged earlier excerpt")
    before = p.compare(expected, r.body(a), rest)
    require(before["relocation_qualified"] and not before["raw_equal"], "earlier count")
    require(r.sha(r.body(a)) == old["target_body_sha256"], "original digest")
    return dict(start=a, end=a+len(raw), source_body_sha256=r.sha(expected),
                target_body_sha256=old["target_body_sha256"], comparison=before, relocations=rest)


def verify_raw(a, raw, fields):
    native = r.body(a)
    require(q.place(raw, a, fields) == native, f"complete placement {a:#x}")
    stats = p.compare(raw, native, fields)
    require(stats["relocation_qualified"] and not stats["raw_equal"], "unaligned operand")
    return stats


def frame(a):
    data = q.stream.target().frame(a)
    return dict(cie=data["cie"].hex(), cfa=data["cfa"].hex(), personality=data["personality"],
                sites=data["sites"] or [], table=(data["lsda"] or b"").hex())


def core(sections):
    """Build once per distinct byte string. Keep the offsets of the actual RELA records."""
    entries, writers, packed, seen = [], [], bytearray(), {}
    layout, selection = [], {}
    for a in sorted(sections):
        raw, item = sections[a]
        if raw not in seen:
            seen[raw] = len(packed)
            packed.extend(raw)
        fields = item["relocations"]
        stats = verify_raw(a, raw, fields)
        require(item["source_body_sha256"] == r.sha(raw) and stats == item["comparison"], "section")
        require(item["target_body_sha256"] == r.sha(r.body(a)), "target")
        require((item["start"], item["end"]) == (a, a+len(raw)), "extent")
        require(all(encode(item[k]) == encode(v) for k,v in frame(a).items()), "unwind")
        if a in WRITERS:
            writers.append(legacy(a, raw, fields))
        if a in NEW:
            entries.append(dict(source_offset=seen[raw], **item))
        offsets = [v["offset"] for v in fields]
        selection[a] = (raw, offsets)
        layout.append([a, seen[raw], len(raw), r.sha(raw), offsets])
    require([v["start"] for v in entries] == list(NEW), "seven new sections")
    return bytes(packed), dict(records=entries, writers=writers, layout=layout, **separate(selection))


def graph_data(full):
    require(set(full) == set(FIELDS), "whole support set")
    return [[a, len(r.body(a)), len(q.offsets(a)), full[a], r.sha(r.body(a))] for a in sorted(full)]


def switches():
    return [dict(address=address, offsets=targets(r.read(address, 4*len(labels)),
                address, a, labels)) for address,(a,labels) in sorted(TABLES.items())]


def assemble(test, retained, samples, controls):
    output, full, tables, helper, outside = test
    require(test[:4] == retained[:4], "test and retained links")
    catalog = switches()
    require({v["address"]:v["offsets"] for v in catalog} == tables, "switch targets")
    binary, primary = core(output)
    limits = [dict(address=a, tested=sorted(outside[a]), retained=sorted(retained[-1][a]),
                   target=len(r.body(a))) for a in sorted(outside)]
    require(outside.keys() == retained[-1].keys(), "same boundaries")
    totals = {name:dict(bytes=len(data), sha256=r.sha(data), rows=data.count(b"\n"))
              for name,data in samples.items()}
    document = dict(sha256=r.SHA, **primary, switches=catalog, graph=graph_data(full),
                    hex_helper=helper, outside=limits, outputs=totals, controls=controls)
    return binary, encode(document)


def section(code, row):
    a, pos, size, digest, offsets = row
    raw = code[pos:pos+size]
    require(size == len(raw) and r.sha(raw) == digest, "section digest")
    fields = []
    for off, target in zip(offsets, FIELDS[a], strict=True):
        kind, label = role(target)
        fields.append(dict(offset=off, width=4, kind=kind, addend=-4, role=label, destination=target))
    item = dict(start=a, end=a+size, source_body_sha256=digest, target_body_sha256=r.sha(r.body(a)),
                comparison=p.compare(raw, r.body(a), fields), relocations=fields, **frame(a))
    return raw, item


def replay():
    code = (HERE / "bodies.bin").read_bytes()
    doc = json.loads((HERE / "records.json").read_bytes())
    require(doc["sha256"] == r.SHA, "node #115")
    sections = {row[0]:section(code,row) for row in doc["layout"]}
    packed, core_data = core(sections)
    require(code == packed, "packed objects")
    for key,value in core_data.items():
        require(encode(doc[key]) == encode(value), "replay "+key)
    full = {row[0]:row[3] for row in doc["graph"]}
    require(graph_data(full) == doc["graph"], "call graph")
    require(all(full[a] == r.sha(raw) for a,(raw,_) in sections.items()), "origin")
    require(doc["switches"] == switches(), "switches")
    return doc


if __name__ == "__main__":
    data = replay()
    print("verified", len(data["records"]), "new comparisons and", len(data["writers"]), "old writers")
