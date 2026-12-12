"""RE-002. Place withheld Serde visit_u8 defaults via sibling decoder branches."""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
import csv
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
BASE = HERE.with_name("RE-002-node115-serde-visitor-segments")


def digest(blob):
    return sha256(blob).hexdigest()


def require(test, message):
    if not test:
        raise ValueError(message)


def load(path, expected):
    raw = path.read_bytes()
    require(digest(raw) == expected, "changed input " + path.name)
    return raw


load(BASE / "rebuild.py", "8c80cb0c46f8479d395aef9a03cad917b3d4e89822f7677ec3e7649884aa49cc")
S = runpy.run_path(str(BASE / "rebuild.py"))
B, P = S["S"]["BRANCH"], S["P"]


def exclude_descendants(held, cohort):
    """Exclude earlier predictions that depend even indirectly on the held bodies."""
    edges = {}
    inputs = {}

    def read(stem, name):
        path = HERE.with_name("RE-002-node115-serde-visitor-" + stem) / name
        data = path.read_bytes()
        inputs[stem.removesuffix("-link")] = digest(data)
        return data

    for stem, fields in (("link", ("anchor",)), ("runs", ("left", "right"))):
        lines = read(stem, "predictions.tsv").decode().splitlines()
        for row in csv.DictReader(lines, delimiter="\t"):
            if not int(row["unequal_bytes"]):
                edges[int(row["start"], 16)] = {int(row[f], 16) for f in fields}
    for stem, fields in (("peer", ()), ("got", ("anchor",)), ("label", ("u8_witness", "bool_witness")),
                         ("branch", ()), ("stride", ("anchor",))):
        data = json.loads(read(stem + "-link", "linked-comparison.json"))
        for row in data["records"]:
            refs = {row[f] for f in fields}
            if stem == "branch":
                refs.add(row["bytes_path"][-1][-1])
            edges[row["start"]] = refs
    require(inputs == cohort["inputs"] and len(edges) == 25274, "previous visitor evidence")
    for row in cohort["records"]:
        if not row["relocations"]:
            edges[row["start"]] = {row["proposal"]["anchor"]}
    excluded = held.copy()
    while True:
        extra = {a for a, parents in edges.items() if parents & excluded} - excluded
        if not extra:
            return excluded
        excluded.update(extra)


def paths(clean, text, ends, relocs, methods, held):
    """Only disassembled edges can contribute. Exclude all intermediate visitors."""
    base = text["address"]
    code = clean[text["offset"]:text["offset"]+text["size"]]
    got, = (s for s in P["PRIOR"]["sections"](clean) if s["name"] == ".got")
    low, high = got["address"], got["address"] + got["size"]
    starts = sorted(ends)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    possible = defaultdict(set)
    for match in re.compile(rb"(?=([\xe8\xe9]|\xff[\x15\x25]))").finditer(code, 0, len(code)-5):
        site = base + match.start()
        size = len(match[1])+4
        target = site + size + struct.unpack_from("<i", code, match.start()+size-4)[0]
        slot = 0
        if size == 6:
            if target % 8 or not low <= target <= high-8:
                continue
            slot = target
            target = relocs.get(slot)
        if target not in ends:
            continue
        i = bisect_right(starts, site)-1
        if i < 0:
            continue
        source = starts[i]
        if source not in methods and target != source and site+size <= ends[source]:
            possible[target].add((source, site, slot, target))

    @lru_cache(None)
    def calls(a):
        return {(site, size) for site, size, op, _ in decoder.disasm_lite(code[a-base:ends[a]-base], a)
                if op in ("call", "jmp")}

    @lru_cache(None)
    def incoming(a):
        return sorted(e for e in possible[a] if (e[1], 6 if e[2] else 5) in calls(e[0]))

    alternate = defaultdict(list)
    for b, method in sorted(methods.items()):
        if method != "bytes":
            continue
        for end in incoming(b):
            for first in incoming(end[0]):
                alternate[first[0]].append((first, end))
    for a in sorted(held):
        for end in incoming(a):
            for middle in incoming(end[0]):
                left = (middle, end)
                options = [left] + [(first, *left) for first in incoming(middle[0]) if first[0] != end[0]]
                for route in options:
                    callers = {e[0] for e in route}
                    for right in alternate.get(route[0][0], ()):
                        if right[1][0] not in callers:
                            yield route, right


def plan(clean, text, ro, relro, relocs, ends, sources, methods, ctors, rows, held, excluded):
    delta = text["offset"] - text["address"]

    def read(a):
        require(a not in held, "held function")
        return clean[a+delta:ends[a]+delta]

    slot, template = P["fixed_targets"](clean, ro, relocs, read)
    for a, (blob, fields) in ctors.items():
        require(P["compare"](blob, read(a), fields)["relocation_qualified"], "constructor")

    @lru_cache(None)
    def authenticate(b):
        require(b not in excluded and methods[b] == "bytes", "non-independent witness")
        body = read(b)
        bound = tuple(b+pos-add+struct.unpack_from("<i", body, pos)[0] for pos, _, add in sources[b][1])
        table, got, display, message, ctor = bound
        require((got, message) == (slot, template) and ctor in ctors, "wrong shared roles")
        require(read(display) == S["THUNK"], "display thunk")
        require(P["PRIOR"]["resolve_expected_vtable"](clean, text, ro, relro, relocs, ends, table),
                "invalid expected-value table")
        require(P["place"](sources[b], b, bound) == body, "visit_bytes mismatch")
        return bound

    def tail(a):
        body, fields = sources[a]
        return body[fields[-1][0]+4:]

    paths_by_method = defaultdict(list)
    for left, right in paths(clean, text, ends, relocs, methods, held):
        a, b = left[-1][-1], right[-1][-1]
        if b in excluded or not 0 < a-b < 2**21:
            continue
        if len(sources[b][0]) != len(sources[a][0])+1 or tail(a) != tail(b):
            continue
        # Prefer the shorter route and then the closest preceding specialization.
        rank = (len(left), a-b, abs(left[0][1]-right[0][1]))
        paths_by_method[a].append((rank, left, right))
    planned = {}
    for a, options in sorted(paths_by_method.items()):
        _, left, right = min(options)
        bound = authenticate(right[-1][-1])
        require(list(bound[1:]) == rows[a]["shared"], "changed shared fields")
        planned[a] = (left, right, len(options), bound, P["place"](sources[a], a, bound))
    return planned


def replay(deps):
    raw = load(BASE / "comparison.json", "b75f827d25f339d39ecc0944908e3740fa39b5b17ea9da64e944ee3a0f4007d9")
    old = json.loads(raw)
    placed = load(BASE / "placed.bin", "ac01eb2953d44e0e07c72d45746706066df7ca32322ed506bea075cd5a700c89")
    require(old["target_sha256"] == P["TARGET"] and old["placed_sha256"] == digest(placed), "baseline")
    image, text, ro, relro, relocs, ends = B["inputs"]()
    sources, methods, ctors = P["load_methods"](deps)
    rows = {r["start"]: r for r in old["records"] if r["relocations"]}
    held = {a for a in rows if methods[a] == "u8"}
    require(len(rows) == 2887 and len(held) == 1130, "u8 cohort")
    excluded = exclude_descendants(held, old)
    delta = text["offset"] - text["address"]
    clean = bytearray(image)
    for a in held:
        require(len(sources[a][0]) == ends[a]-a, "FDE extent")
        clean[a+delta:ends[a]+delta] = bytes(ends[a]-a)
    planned = plan(bytes(clean), text, ro, relro, relocs, ends, sources, methods, ctors, rows, held, excluded)

    records, failures = [], []
    code, rejected = bytearray(), bytearray()
    stats = Counter(held=len(held), descendants=len(excluded)-len(held), proposed=len(planned))
    for a, (left, right, count, bound, candidate) in planned.items():
        body, fields = sources[a]
        row = rows[a]
        pos = row["source_offset"]
        prior = placed[pos:pos+len(body)]
        require(digest(prior) == row["source_body_sha256"] and digest(body) == row["unlinked_sha256"],
                "previous placement")
        require(P["place"]((body, fields[1:]), a, bound[1:]) == prior, "four shared references")
        native = image[a+delta:ends[a]+delta]
        off = fields[0][0]
        require(prior[:off] == native[:off] and prior[off+4:] == native[off+4:], "unrelated mismatch")
        match = candidate == native
        buf = code if match else rejected
        item = dict(id=row["id"], start=a, end=ends[a], length=len(body), offset=len(buf),
                    prior_sha256=digest(prior), unlinked_sha256=digest(body), sha256=digest(candidate),
                    bindings=bound, paths=count, u8_path=left, bytes_path=right)
        buf.extend(candidate)
        if not match:
            item["differences"] = [i for i, (x, y) in enumerate(zip(candidate, native)) if x != y]
            stats.update(rejected=1, rejected_bytes=len(body), failed_positions=len(item["differences"]))
            failures.append(item)
            continue
        require(prior != native, "already exact")
        for j, (field, _, _) in enumerate(fields):
            wrong = list(bound)
            wrong[j] += 8
            shifted = P["place"](sources[a], a, wrong)
            require(shifted[field:field+4] != native[field:field+4], "field shift")
        stats.update(exact=1, exact_bytes=len(body), controls=len(fields),
                     gain=sum(x != y for x, y in zip(prior, native)))
        stats["depth_"+str(len(left))] += 1
        records.append(item)
    report = dict(target_sha256=P["TARGET"], previous_sha256=digest(raw), linked_sha256=digest(code),
                  rejected_sha256=digest(rejected), summary=dict(stats), records=records, rejected=failures)
    print(dict(stats))
    return {"linked-comparison.json": S["serialize"](report), "linked-code.bin": code, "rejected.bin": rejected}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--build-dir", type=Path)
    group.add_argument("--deps", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in replay(P["build"](args.build_dir) if args.build_dir else args.deps).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, "changed " + name)
        print(digest(data), name)
