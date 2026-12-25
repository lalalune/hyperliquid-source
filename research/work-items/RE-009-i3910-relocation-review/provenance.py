"""Read the saved compiler records and prior placement evidence, without an ELF argument."""
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
import json
import struct

HERE = Path(__file__).resolve().parent
ROOT = "research/work-items/"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DISPLAY = 0x16940B0
ARC = 0x1696780
GROUP = 0x5B57A00


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return sha256(data).hexdigest()


def integer(x):
    return int(x, 0) if isinstance(x, str) else x


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def read(path):
    if path.startswith("@/"):
        file = HERE / path[2:]
    else:
        require(path.startswith(ROOT), "expected a work-item path")
        file = Path(path)
    return file.read_bytes()


@lru_cache(maxsize=12)
def parsed(path):
    return json.loads(read(path))


def value(spec):
    path, pointer = spec
    data = parsed(path)
    for key in pointer:
        data = data[key]
    return data


def body(spec, n, stale=False):
    if isinstance(spec, list):
        result = bytes.fromhex(value(spec))
    else:
        data = read(spec["path"])
        if spec["encoding"] == "hex":
            data = bytes.fromhex(data.decode())
        else:
            require(spec["encoding"] == "binary", "unknown byte source")
        start = spec.get("offset", 0)
        result = data[start:start+n]
        require((sha(result) == spec["body_sha256"]) != stale, "source digest")
    require(len(result) == n, "source interval")
    return result


def normalize(r, symbol_first=False):
    if isinstance(r, list):
        if symbol_first:
            offset, label, kind, addend, *_ = r
        else:
            offset, kind, addend, label, *_ = r
        return [offset, kind, addend, label]
    require(r.get("width", r.get("size", 4)) == 4, "source field width")
    return [r["offset"], r.get("kind", r.get("type")), r.get("addend"), r.get("symbol")]


def associate(row):
    """Resolve the original RELA labels. The later typed probes are kept separate."""
    a = row["start"]
    n = row["end"] - a
    raw = body(row["compiler"], n)
    require(sha(raw) == row["compiler_sha256"], "compiler digest")
    if "wave4" in row:
        earlier = value(row["wave4"])
        require(earlier["id"] == row["id"] and earlier["start"] == a, "wave 4 subject")
        require(earlier["source_body_sha256"] == sha(raw), "wave 4 compiler digest")
    if "companion" in row:
        require(body(row["companion"], n) == raw, "compiler companion")
    if "stale_offset" in row:
        old = parsed(ROOT+"RE-009-node115-agy-storage-relocation-fields/pre_promotion.json")
        match, = [r for r in old["windows"] if r["start"] == a]
        require(match["source"] == row["stale_offset"], "frozen historical slice")
        body(row["stale_offset"], n, stale=True)
    fields = [normalize(r, row.get("field_order") == "symbol_first") for r in value(row["fields"])]
    offsets = [r[0] for r in fields]
    require(len(fields) == row["field_count"] and len(set(offsets)) == len(fields), "field count")
    if "symbols" in row:
        refs = value(row["symbols"])
        for r, symbol in zip(fields, refs, strict=True):
            require(r[0] == symbol.get("offset", r[0]), "symbol offset")
            r[3] = symbol["symbol"]
    changes = {}
    if "earlier" in row or "linked_fields" in row:
        linked = "linked_fields" in row
        source = value(row["linked_fields"] if linked else row["earlier"])
        old = {r["offset"]: normalize(r) for r in source}
        require(sorted(offsets) == sorted(old) and len(old) == len(source), "historical offsets")
        for r in fields:
            i = r[0]
            if r[2] is None:
                require("peer" in row and old[i][1] == r[1], "missing addend provenance")
                r[2] = old[i][2]
            if old[i][1:3] != r[1:3]:
                changes[i] = {"prior": old[i][1:3], "source": "linked" if linked else "census"}
        if linked:
            # --emit-relocs records can refer to a merged output section.
            # Every byte outside those fields must equal the ET_REL source.
            other = bytearray(body(row["linked_source"], n))
            for i in offsets:
                require(other[i:i+4] != bytes(4), "expected a linked displacement")
                other[i:i+4] = bytes(4)
            require(other == raw, "linked code outside the compiler fields")
    last = 0
    fields.sort()
    for i, kind, add, symbol in fields:
        require(last <= i <= n - 4 and raw[i:i+4] == bytes(4), "unlinked field or overlap")
        require(kind in (2, 4, 9) and type(add) is int and isinstance(symbol, str) and symbol,
                "incomplete compiler field")
        last = i + 4
    typed = {}
    if a == 0x38C2E00:
        snapshot = parsed("@/snapshot.json")[hex(a)]
        require(bytes.fromhex(snapshot["body"]) == raw and
                [r[:3] for r in snapshot["fields"]] == [r[:3] for r in fields], "snapshot object")
        typed = {r[0]: r[3] for r in snapshot["fields"]}
    if row["group"] == "shard-placement" and n == 1056:
        route = parsed(ROOT+"RE-009-i3910-router-reference/compiler.json")["route"]
        require(bytes.fromhex(route["body"]) == raw and
                [r[:3] for r in route["fields"]] == [r[:3] for r in fields], "alternate router shape")
        # The last column is the referent index retained before label
        # normalization. It separates two std::sync::Once locations.
        typed = {r[0]: [r[3], r[4]] for r in route["fields"]}
    if a in (GROUP, DISPLAY, ARC):
        if a == GROUP:
            doc = parsed(ROOT+"RE-009-i3910-constructor-proof/links.json")
            build = doc["builds"]["result/writer-bin"]
            index = build["roots"]["GROUP"]["symbols"][0]
            shape, _, names = build["sections"][str(index)]["object"]
            probe = doc["shapes"][shape]
            alternate = [[*triple, doc["names"][j]] for triple, j in zip(probe["fields"], names, strict=True)]
            code = bytes.fromhex(probe["body"])
        elif a == DISPLAY:
            probe = parsed(ROOT+"RE-009-i3910-db-markers/objects.json")["reader"]
            alternate = probe["fields"]
            code = bytes.fromhex(probe["body"])
        else:
            probe = parsed(ROOT+"RE-009-i3910-owned-placement/objects.json")[8]
            require(not probe["linked"], "Arc source")
            alternate = [normalize(v) for v in probe["relas"]]
            code = bytes.fromhex(probe["text"])
        require(code == raw and [r[:3] for r in alternate] == [r[:3] for r in fields],
                "alternate model changed instruction or field")
        typed = {r[0]: r[3] for r in alternate}
    return raw, fields, changes, typed


def bind(row, fields):
    """Recover S for each field from the cited report. No subject text is read."""
    if not fields:
        return {}
    a = row["start"]
    path, ptr, col, form = row["placement"]
    records = value((path, ptr))
    by_offset = {i: (kind, add, sym) for i, kind, add, sym in fields}
    refs, basis = {}, {}
    if form == "home":
        probe = value(row["model"])
        require([r[:3] for r in probe["fields"]] == [r[:3] for r in fields] and
                sha(bytes.fromhex(probe["body"])) == row["compiler_sha256"], "home model")
        refs = {i: integer(records[label]) for i, kind, add, label in probe["fields"]}
    elif form == "joint":
        entry = value(row["entry"])
        require(integer(entry["target_writer"]) == a, "writer pair")
        refs = {v["offset"]: integer(v[col]) for v in records if v["role"] != "entry"}
        require(entry["field"] not in refs and by_offset[entry["field"]][:2] == (4, -4),
                "Entry reference")
        refs[entry["field"]] = integer(entry["target_entry"])
    elif form == "roles":
        labels = {r["offset"]: r["role"] for r in value(row["fields"])} if row["group"] == "node168-pair" else {
            i: sym for i, _, _, sym in fields}
        refs = {i: integer(records[label]) for i, label in labels.items()}
    elif form == "symbols":
        targets = {by_offset[integer(f["field"])][2]: integer(f[col]) for f in records}
        require(len(targets) == len(records), "ambiguous decoder symbol")
        refs = {i: targets[sym] for i, _, _, sym in fields}
    elif form == "writer":
        targets = parsed(path)["destinations"]
        for r in records:
            item = targets[r[col]]
            # E8 imm32 or FF15 disp32. Independently decoded in verify.py.
            i = integer(r["compiled"]) - a + {4: 1, 9: 2}[item["relocation"]]
            require(item["relocation"] == by_offset[i][0], "writer field class")
            refs[i] = integer(item["destination"])
    else:
        for r in records:
            i = integer(r[0] if isinstance(r, list) else r["offset"])
            kind, add, _ = by_offset[i]
            target = integer(r[col])
            if form == "coarse":
                # Two bad historical -4 addends bias the old key by 24.
                # Preserve the old S+A, then split with the real addend.
                target += r["addend"] - add
            elif form == "plus_addend":
                target -= add
                basis[i] = "prior-" + r["rule"]
            elif form == "effective":
                target -= add + 4
            elif form == "resolved":
                if kind == 9:
                    # This report cites the referent. Its slot comes from
                    # the disjoint ELF replay, never from the instruction.
                    require(target == 0x1680500, "fmt::write referent")
                    target = None
            else:
                require(form in ("base", "constructor", "arc"), "unknown placement basis")
            if form in ("constructor", "arc") or (a == DISPLAY and i in (42, 96, 150, 204, 258)):
                basis[i] = "observed"
            if isinstance(r, dict) and r.get("conditional"):
                basis[i] = "prior-conditional"
            if a == 0x41D5D90 and i in (0x231, 0x312, 0x32A):
                basis[i] = "prior-retained-wrapper"
            require(i not in refs, "duplicate placement")
            refs[i] = target
        if form in ("constructor", "arc"):
            if form == "constructor":
                partial = [(v["offset"], integer(v["predicted_va"])) for v in value(row["partial"])]
            else:
                partial = [(v["offset"], integer(v["placed_target"])) for v in value(row["earlier"])
                           if v["placed"]]
            for i, target in partial:
                require(i not in refs, "overlapping earlier prediction")
                refs[i] = target
    require(refs.keys() == by_offset.keys(), "incomplete placements")
    # These retrospective checks are explicitly separate from how the
    # earlier source got its placed bytes. Preserve both classifications.
    extra = parsed("@/predictions.json")["predictions"].get(hex(a))
    checks = {}
    if extra:
        if "compiler_sha256" in extra:
            require(extra["compiler_sha256"] == row["compiler_sha256"], "replayed model")
        for key, target in extra["bases"].items():
            i = int(key)
            require(refs[i] in (None, target), "disjoint prediction disagrees")
            refs[i] = target
            if a == GROUP:
                checks[i] = ("typed-order" if i in (39, 60) else "writer-order" if i in (280, 295)
                             else "literal-by-exclusion" if i == 89 else "shared-router")
            elif a == DISPLAY:
                checks[i] = "callback-inference" if i in (42, 96, 150, 204, 258) else "table-literal-or-got"
            else:
                checks[i] = "argument-cell"
    return {i: (target, basis.get(i, "prior-placement"), checks.get(i)) for i, target in refs.items()}


def placed(raw, fields, bases, start):
    result = bytearray(raw)
    for i, _, add, _ in fields:
        struct.pack_into("<i", result, i, bases[i] + add - (start + i))
    return bytes(result)
