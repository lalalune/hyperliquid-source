"""RE-002: which jump tables reached by action-dispatch windows are compared with a compiled object, node 115.

For every jump table in data-refs.tsv this reads the target cells (int32 offsets from the table base) and turns them into
block offsets from the start of the reading function. It then looks for the compiled cells in two committed outputs:
  RE-010-node115-dispatch-switches/arms.tsv           source_arm_offset per router arm (from the .rodata relocations of
                                                      the compiled router, see that packet's verify.py); only routers
                                                      whose compiled extent equals the target extent are used;
  RE-010-node115-vote-event-handlers/records.json     objects[].data[].table (block offsets from the compiled table);
  JSON_SOURCES below                                  a compiled-offset list kept in a record whose start is the reader
                                                      (for table_relocations: addend - offset of each .rodata relocation).
A table counts as compared only when every cell equals. Writes jump-tables.tsv with --refresh, otherwise checks it.
"""
import argparse
import csv
import importlib.util
import io
import json
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ITEMS = PACKET.parent
spec = importlib.util.spec_from_file_location("ad_data", PACKET / "data.py")
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)
SWITCHES = ITEMS / "RE-010-node115-dispatch-switches"
EVENTS = ITEMS / "RE-010-node115-vote-event-handlers"

JSON_SOURCES = [
    ("RE-010-node115-inner-dispatch/records.json", "arm_offsets"),
    ("RE-010-node115-key-selector/records.json", "source_table_offsets"),
    ("RE-010-node115-special-addresses/records.json", "source_table_offsets"),
    ("RE-010-node115-admission-freeze/records.json", "table_relocations"),
    ("RE-010-node115-admission-user-class/records.json", "table_relocations"),
    ("RE-010-node115-timed-recording-routers-and-admission/records.json", "compiled_table_offsets"),
]
# Compiled cells kept without a reader start in the record. The reader is the one that packet's verifier checks the
# cells against: dispatch-admission audit() requires 0x36c30f0 + offset == the 0x79afb0 targets; nested-group-selection
# validate_table() checks tables.timed / tables.recording against routers 0x4d90ba0 / 0x4d90d40;
# timed-router-second-instance rust_bodies() requires the shifted build's jumps == the 0x55faa80 landing offsets.
FIXED_SOURCES = [
    ("RE-010-node115-dispatch-admission/records.json", ("classifier_rust_offsets",), 0x36C30F0),
    ("RE-010-node115-nested-group-selection/census.json", ("tables", "timed", "compiled_offsets"), 0x4D90BA0),
    ("RE-010-node115-nested-group-selection/census.json", ("tables", "recording", "compiled_offsets"), 0x4D90D40),
    ("RE-010-node115-timed-router-second-instance/rebuild.json", ("shifted", "jumps"), 0x55FAA80),
]
# compiled_table_hex: the compiled .rodata table; cells are relative to relocations[0].compiled_destination and
# compiled_start is the compiled function (decode_table() in that packet's verify.py).
HEX_SOURCES = ["RE-010-node115-dispatch-low-group-router/records.json"]
# copies[].relocations[] rows labelled jump_table keep arms that the venue verifier requires to equal the compiled
# object's .rodata relocation arms (target_arms == arms in its verify.py).
ARMS_SOURCES = ["RE-010-node115-venue-name-handlers/records.json"]
# records[] named nested_router keep the target table_words; routers.py requires each word == start + jump - table for
# the jumps of its compiled object (compile_nested), so the words stand for the compiled cells.
WORDS_SOURCES = ["RE-010-node115-recording-key-pair/census.json"]
# SUCCESS_TABLE in roles.py keeps (label, block offset from the reader, ...) per arm of the FActionSuccess switch of the
# line serializer SUCCESS; verify_lines.table() requires every .rodata relocation addend of the compiled offset array to
# equal these offsets, and the linked and target tables to equal them too. Read statically (roles.py imports a verifier).
ROLES_SOURCES = ["RE-001-i3906-line-serializer-targets/roles.py"]


def roles_table(path):
    import ast
    names, offsets = {}, None
    for node in ast.parse((ITEMS / path).read_text()).body:
        if not isinstance(node, ast.Assign):
            continue
        target, value = node.targets[0], node.value
        if isinstance(target, ast.Tuple) and isinstance(value, ast.Tuple):
            for t, v in zip(target.elts, value.elts):
                if isinstance(t, ast.Name) and isinstance(v, ast.Constant):
                    names[t.id] = v.value
        elif isinstance(target, ast.Name) and target.id == "SUCCESS_TABLE":
            offsets = [e.elts[1].value for e in value.elts]
    return names["SUCCESS"], offsets


def fixed_lists():
    out = []
    for path, keys, reader in FIXED_SOURCES:
        x = json.loads((ITEMS / path).read_text())
        for k in keys:
            x = x[k]
        out.append((path, reader, list(x)))
    for path in HEX_SOURCES:
        for r in json.loads((ITEMS / path).read_text())["records"]:
            raw = bytes.fromhex(r["compiled_table_hex"])
            base = r["relocations"][0]["compiled_destination"]
            assert r["relocations"][0]["role"] == "table"
            cells = struct.unpack("<%di" % (len(raw) // 4), raw)
            out.append((path, r["start"], [base + c - r["compiled_start"] for c in cells]))
    for path in ARMS_SOURCES:
        for c in json.loads((ITEMS / path).read_text())["copies"]:
            for r in c["relocations"]:
                if r.get("label") == "jump_table":
                    out.append((path, c["start"], [int(a, 16) for a in r["arms"]]))
    for path in ROLES_SOURCES:
        reader, offsets = roles_table(path)
        out.append((path, reader, offsets))
    for path in WORDS_SOURCES:
        for r in json.loads((ITEMS / path).read_text())["records"]:
            if r.get("name") == "nested_router":
                out.append((path, r["start"], [r["table"] + w - r["start"] for w in r["table_words"]]))
    return out


def nested(x, key):
    if isinstance(x, dict):
        if isinstance(x.get(key), list):
            return x[key]
        for v in x.values():
            got = nested(v, key)
            if got is not None:
                return got
    return None


def json_lists(path, key):
    out = []

    def walk(x):
        if isinstance(x, dict):
            if isinstance(x.get("start"), int) and key == "table_relocations":
                rel = nested(x, key)
                if rel:
                    out.append((x["start"], [addend - off for off, kind, symbol, addend in rel]))
            elif isinstance(x.get("start"), int) and isinstance(x.get(key), list):
                out.append((x["start"], x[key]))
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)
    walk(json.loads((ITEMS / path).read_text()))
    return out


def compiled_tables():
    out = {}
    recs = json.loads((SWITCHES / "records.json").read_text())["records"]
    arms = list(csv.DictReader(io.StringIO((SWITCHES / "arms.tsv").read_text()), delimiter="\t"))
    for r in recs:
        if r["source_bytes"] != r["end"] - r["start"]:
            continue
        rows = sorted((int(a["index"]), int(a["source_arm_offset"], 16)) for a in arms if a["switch"] == r["name"])
        out[(r["table_va"], r["start"])] = ([o for _, o in rows], SWITCHES.name)
    ev = json.loads((EVENTS / "records.json").read_text())
    for r in ev["records"]:
        for o in ev["objects"]:
            if (o["symbol"], o["copy"]) != (r["symbol"], r["copy"]):
                continue
            for cell in o["data"].values():
                if "table" in cell:
                    out.setdefault(("event", r["start"]), ([], EVENTS.name))[0].append(cell["table"])
    for path, key in JSON_SOURCES:
        for start, cells in json_lists(path, key):
            out.setdefault(("json", start), ([], []))
            out[("json", start)][0].append(cells)
            out[("json", start)][1].append(path.split("/")[0])
    for path, start, cells in fixed_lists():
        out.setdefault(("json", start), ([], []))
        out[("json", start)][0].append(cells)
        out[("json", start)][1].append(path.split("/")[0])
    return out


def build():
    data, secs, extents = D.load()
    found = D.refs(data, secs, extents)
    ro = secs[".rodata"]
    comp = compiled_tables()
    rows = []
    tables = [r for r in csv.DictReader(io.StringIO((PACKET / "data-refs.tsv").read_text()), delimiter="\t")
              if r["kind"] == "jump table"]
    for r in tables:
        t, size = int(r["start"], 16), int(r["size"])
        off = ro["offset"] + t - ro["address"]
        cells = struct.unpack("<%di" % (size // 4), data[off:off + size])
        readers = sorted(set().union(*[found[v] for v in found if t <= v < t + size]))
        for f in readers:
            blocks = [c + t - f for c in cells]
            where, equal = "-", 0
            if (t, f) in comp and comp[(t, f)][0] == blocks:
                where, equal = comp[(t, f)][1], 1
            elif ("json", f) in comp and blocks in comp[("json", f)][0]:
                cands, names = comp[("json", f)]
                where, equal = names[cands.index(blocks)], 1
            elif (t, f) in comp:
                where = comp[(t, f)][1]
            elif ("json", f) in comp and any(len(c) == len(blocks) for c in comp[("json", f)][0]):
                where = comp[("json", f)][1][0]
            elif ("event", f) in comp:
                cands, where = comp[("event", f)]
                equal = int(blocks in cands)
            rows.append(dict(table=hex(t), bytes=size, cells=size // 4, reader=hex(f), compared_in=where,
                             all_cells_equal=equal))
    buf = io.StringIO()
    wr = csv.DictWriter(buf, fieldnames=list(rows[0]), delimiter="\t", lineterminator="\n")
    wr.writeheader()
    for row in rows:
        wr.writerow(row)
    return buf.getvalue(), rows


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--refresh", action="store_true")
    args = ap.parse_args()
    tsv, rows = build()
    if args.refresh:
        (PACKET / "jump-tables.tsv").write_text(tsv)
    elif (PACKET / "jump-tables.tsv").read_text() != tsv:
        raise SystemExit("committed jump-tables.tsv differs from a fresh run")
    seen = {}
    for r in rows:
        seen[r["table"]] = max(seen.get(r["table"], 0), r["all_cells_equal"]), r["bytes"]
    ok = [t for t, (e, _) in seen.items() if e]
    print("jump tables", len(seen), "bytes", sum(b for _, b in seen.values()))
    print("compared with a compiled table, all cells equal:", len(ok), "bytes", sum(seen[t][1] for t in ok))
    mismatch = [r for r in rows if r["compared_in"] != "-" and not r["all_cells_equal"]]
    print("compared but different:", len(mismatch))
    print("jumptables.py: OK")


if __name__ == "__main__":
    main()
