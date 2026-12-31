"""Place the three state.rs:340 group boundaries from disjoint ELF inputs."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
PREV = HERE.parent / "RE-009-node115-abci-hash-batch-identity"
sys.path.insert(0, str(HERE))
from rebuild import rebuild
sys.path.insert(0, str(PREV))
from check import ROOT, Target, compare, functions, require, sha
from links import edges, imports

LIVE = 0x229B760
SLOW = (0x5618890, 0x5618990)
STARTS = (LIVE, *SLOW)
ROLES = ("collect", "location", "assert", "output", "cleanup", "input", "resume", "cleanup")
KINDS = (4, 2, 9, 4, 9, 4, 4, 9)


def _strict_object_pairs_226_0334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def bindings(t):
    # Seed with already compared producer and drop functions, never their callers'
    # operand tables. Identify the collectors by their own outgoing edges.
    producers = {0x2A6D9D0, 0x5B5C2D0, 0x5B5C380}
    collectors = {}
    trailers = set()
    for start, fde in t.fdes.items():
        size = fde["end"] - start
        if size not in (427, 446):
            continue
        require(start not in STARTS, "circular collector")
        refs = [(op, va) for op, va, _ in edges(t, start)]
        if not refs or refs[0][0] != "call" or refs[0][1] not in producers:
            continue
        producer = refs[0][1]
        require(producer not in collectors and refs[-2][0] == refs[-1][0] == "call",
                "collector ambiguity")
        collectors[producer] = start
        trailers.add((refs[-2][1], refs[-1][1]))
    require(collectors.keys() == producers and len(trailers) == 1, "collector disagreement")
    (resume, cleanup), = trailers
    require(imports(t)[resume] == "_Unwind_Resume" and t.relative[cleanup] in t.fdes,
            "cleanup linkage")
    # Order the two slow copies by the other parallel dispatch in their outer
    # callers. Only the local rank correspondence is hypothesized.
    dispatch = {}
    for caller in (0x5B38500, 0x5B3A2D0):
        calls = [va for op, va, _ in edges(t, caller) if op == "call" and va in t.fdes]
        wrapper, = set(calls) & set(SLOW)
        peer = calls[calls.index(wrapper) + 1]
        require(wrapper not in dispatch and peer not in dispatch.values(), "ambiguous caller")
        dispatch[wrapper] = peer
    order = [LIVE, *sorted(dispatch, key=dispatch.get)]
    locations = []
    filename = b"l1/src/abci/state.rs"
    for slot, va in t.relative.items():
        if 0x430400 <= va < 0xB9EA40 and t.read(va, len(filename)) == filename:
            if t.read(slot + 8, 16) == struct.pack("<QII", len(filename), 340, 21):
                locations.append(slot)
    require(len(locations) == 2, "location copies")
    assertion, = [slot for slot, va in t.relative.items() if va == 0x167BBB6]
    refs = {}
    for start, producer in zip(order, sorted(producers), strict=True):
        nearest = lambda sites: min(sites, key=lambda a: abs(a - start))
        refs[start] = {"collect": collectors[producer], "location": sorted(locations)[start != LIVE],
                       "assert": assertion, "output": nearest([0x2305400, 0x5B16EF0]),
                       "input": nearest([0x22FC7F0, 0x5623030, 0x5B0C670]),
                       "resume": resume, "cleanup": cleanup}
    return refs, [dict(wrapper=s, dispatch=dispatch.get(s), producer=p, collector=collectors[p])
                  for s, p in zip(order, sorted(producers), strict=True)]


def place(start, body, fields, refs):
    require(start in STARTS and len(body) == (302 if start == LIVE else 246), "extent")
    require(len(fields) == len(ROLES) and set(refs) == set(ROLES), "incomplete bindings")
    placed = bytearray(body)
    end = 0
    for field, role, kind in zip(fields, ROLES, KINDS, strict=True):
        off = field["offset"]
        require(field["kind"] == kind and field["role"] == role and field["addend"] == -4
                and field["width"] == 4 and off >= end and body[off:off+4] == bytes(4), "RELA")
        struct.pack_into("<i", placed, off, refs[role] + field["addend"] - start - off)
        end = off + 4
    return bytes(placed)


def units_from_build():
    objects = rebuild(ROOT, PREV, functions)
    units = {}
    source = bytearray()
    for name, (symbol, body, fields) in objects.items():
        output = "live_probe..Output" if name == "live_probe" else "batch_probe..row..CheckedAction"
        tokens = ("collect_with_consumer", ".data.rel.ro.", "assert_failed", output,
                  "panic_in_cleanup", "option..Option$LT$" + name + "..Status", "_Unwind_Resume",
                  "panic_in_cleanup")
        relocs = []
        for (row, sym, _), role, token in zip(fields, ROLES, tokens, strict=True):
            require(token in sym, sym)
            relocs.append(dict(row, role=role, symbol=sym))
        units[name] = dict(symbol=symbol, offset=len(source), length=len(body),
                           sha256=sha(body), relocations=relocs)
        source.extend(body)
    return units, bytes(source)


def reproduce(t, units, source):
    refs, routes = bindings(t)
    require(len(source) == 548 and set(units) == {"live_probe", "batch_probe"}, "units")
    linked = bytearray()
    records = []
    for start in STARTS:
        unit = units["live_probe" if start == LIVE else "batch_probe"]
        off = unit["offset"]
        body = source[off:off+unit["length"]]
        fields = unit["relocations"]
        require(sha(body) == unit["sha256"], "source hash")
        predicted = place(start, body, fields, refs[start])
        target = t.body(start)
        before = compare(body, target, fields)
        require(before["relocation_qualified"] and predicted == target, hex(start))
        records.append(dict(start=start, fde=t.fdes[start]["fde"], offset=len(linked),
                            source_sha256=sha(body), bindings=refs[start], unplaced=before,
                            linked_sha256=sha(predicted), placed=compare(predicted, target, [])))
        linked.extend(predicted)
    return dict(target_sha256=sha(t.data), units=units, routes=routes, records=records), linked


def verify(build=False, write=False):
    if build:
        units, source = units_from_build()
    else:
        units = json.loads((HERE / "records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_226_0334)["units"]
        source = (HERE / "source.bin").read_bytes()
    records, linked = reproduce(Target(), units, source)
    for name, data in [("source.bin", source), ("linked.bin", linked),
                       ("records.json", (json.dumps(records, indent=2) + "\n").encode())]:
        if write and build:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, name)
    print(HERE.name, records["target_sha256"])
    for row in records["records"]:
        print(hex(row["start"]), row["unplaced"]["raw_equal_bytes"], "before,",
              row["placed"]["raw_equal_bytes"], "after, no masks")


if __name__ == "__main__":
    verify("--rebuild" in sys.argv, "--write" in sys.argv)
