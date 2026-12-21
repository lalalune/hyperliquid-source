"""Replay the line placements from the submitted compiler sections."""
import json
import struct

import placements
from roles import (HERE, EARLY, LATE, SUCCESS, ROOTS, NEW, FIELDS, DESCRIPTORS,
                   TABLE, p, q, r, require)
from verify_lines import table_offsets

MATCHES = {281: 94, 326: 124, 388: 93, 736: 30, 824: 58, 472: 82, 2600: 3}


def dump(doc):
    return (json.dumps(doc, indent=2)+"\n").encode()


def population(a, raw, fields):
    count = placements.census(raw, [f["offset"] for f in fields])
    expected = sorted(placements.previous()) if a in ROOTS else (
        [EARLY, LATE] if a in (EARLY, LATE) else [a])
    require(count["functions"] == MATCHES[len(raw)] and count["matches"] == expected, "census")
    return count


def unplaced(raw, a, item):
    native = r.body(a)
    fields = item["relocations"]
    require((item["start"], item["end"]) == (a, a+len(native)), "interval")
    require(item["source_body_sha256"] == r.sha(raw) and
            item["target_body_sha256"] == r.sha(native), "two hashes")
    require(q.place(raw, a, fields) == native, "placed bytes")
    stats = p.compare(raw, native, fields)
    require(stats == item["comparison"] and stats["relocation_qualified"], "raw and fixed bytes")
    info = q.stream.target().frame(a)
    expected = dict(cie=info["cie"].hex(), cfa=info["cfa"].hex(), personality=info["personality"],
                    sites=info["sites"] or [], table=(info["lsda"] or b"").hex())
    require(all(dump(item[key]) == dump(value) for key, value in expected.items()), "unwind")
    return fields


def earlier(a, raw, row, choice):
    body = placements.partial(raw, a, row["relocations"])
    operand, = [f for f in row["relocations"] if f["offset"] == 79]
    require(operand["destination"] == choice["destination"] == ROOTS[a], "bound call")
    linked = bytearray(body)
    struct.pack_into("<i", linked, 79, choice["destination"]-a-83)
    require(linked == r.body(a), "final call")
    before = p.compare(body, r.body(a), [operand])
    return dict(start=a, end=a+388, source_body_sha256=r.sha(body), target_body_sha256=r.sha(linked),
                comparison=before, relocations=[operand], basis=choice["basis"])


def evidence(rows, code):
    raw = {}
    seen = {}
    pos = 0
    counts = {}
    require([item["start"] for item in rows] == [*NEW, *ROOTS], "row order")
    for item in rows:
        a = item["start"]
        off = item["source_offset"]
        piece = code[off:off+item["end"]-a]
        if piece not in seen:
            seen[piece] = pos
            pos += len(piece)
        require(off == seen[piece], "source offset")
        fields = unplaced(piece, a, item)
        raw[a] = piece, [f["offset"] for f in fields]
        counts[len(piece)] = population(a, piece, fields)
    require(pos == len(code), "all compiler bytes accounted for")
    choices = placements.choose({a: (*raw[a], *raw[t]) for a, t in ROOTS.items()})
    writers = [earlier(item["start"], raw[item["start"]][0], item, choices[item["start"]])
               for item in rows if item["start"] in ROOTS]
    return dict(writers=writers, former=placements.former(), populations=list(counts.values()),
                callers=placements.callers(), offsets=table_offsets(r.read(TABLE, 60), TABLE, SUCCESS))


def assemble(inspection, samples, stock):
    output, full, outside, descriptors, table, hex_hash, choices = inspection
    code, seen, rows = bytearray(), {}, []
    for a in (*NEW, *ROOTS):
        raw, row = output[a]
        if raw not in seen:
            seen[raw] = len(code)
            code.extend(raw)
        rows.append(dict(source_offset=seen[raw], **row))
    core = evidence(rows, bytes(code))
    require(table == core["offsets"], "compiler table")
    require(all(x["basis"] == choices[x["start"]]["basis"] for x in core["writers"]), "selection")
    graph = [dict(start=a, length=len(r.body(a)), operands=len(FIELDS[a]), source_body_sha256=full[a],
                  target_body_sha256=r.sha(r.body(a))) for a in sorted(full)]
    tags = [dict(address=a, value=descriptors[a]) for a in sorted(descriptors)]
    limits = [dict(address=a, object_lengths=sorted(outside[a]), target_length=len(r.body(a)))
              for a in sorted(outside)]
    outputs = {k:dict(length=len(v), sha256=r.sha(v), rows=v.count(b"\n")) for k, v in samples.items()}
    doc = dict(sha256=r.SHA, records=rows, **core, graph=graph, tags=tags, hex_helper=hex_hash,
               outside=limits, jsonl=outputs, stock=stock)
    return dump(doc), bytes(code)


def replay():
    doc = json.loads((HERE / "records.json").read_bytes())
    code = (HERE / "bodies.bin").read_bytes()
    require(doc["sha256"] == r.SHA, "Linux #115")
    data = evidence(doc["records"], code)
    for key, value in data.items():
        require(dump(value) == dump(doc[key]), "static replay "+key)
    require([z["start"] for z in doc["graph"]] == sorted(FIELDS), "complete graph")
    for edge in doc["graph"]:
        a = edge["start"]
        require(edge["operands"] == len(q.offsets(a)) and edge["length"] == len(r.body(a))
                and edge["target_body_sha256"] == r.sha(r.body(a)), "edge")
    require([t["address"] for t in doc["tags"]] == sorted(DESCRIPTORS), "tag set")
    for tag in doc["tags"]:
        name, header, text, address, i = DESCRIPTORS[tag["address"]]
        require(tag["value"] == [name.decode(), i, text.decode()] and r.read(header, len(name)) == name
                and r.read(address, len(text)) == text, "tag value")
    return doc


if __name__ == "__main__":
    result = replay()
    print("placements", len(result["writers"]), "serializer functions", len(NEW),
          "reference functions", len(result["graph"]))
