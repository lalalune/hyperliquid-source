"""Compare rmp-serde 1.3.0 container serializers with unregistered complete node #115 FDEs.

census.py                          verify stored records against the authenticated capture
census.py --write BUILD [BUILD2]   select from build.sh output; BUILD2 must reproduce BUILD
census.py --register               also write this packet shard and pin its evidence digests
"""
from bisect import bisect_left
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry, require  # noqa: E402

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REL = HERE.relative_to(ROOT).as_posix()
PREFIX = "node115-vendored-p20-rmp-"
SHARD = "research/byte-windows/vendored-p20-rmp.json"
MIN_LITERAL = 36
helper = runpy.run_path(str(HERE.parent / "RE-002-i3929-serde-content-visitor-census/census.py"))
OWNERS = {"rmp_serde": "1.3.0", "serde_core": "1.0.229", "rmp": "0.8.15"}
UNITS = (12, 6, 3)
RMP = re.compile(r"_ZN3rmp6encode((?:\d+[a-z_]+)+?)17h")


def digest(data):
    return sha256(data).hexdigest()


def owner(symbol):
    """Dependency that owns a symbol. Probe types, probe functions and drop glue earn nothing."""
    if "p20_rmp" in symbol or not symbol.startswith("_ZN") or "drop_in_place" in symbol:
        return None
    head = symbol.split("$LT$", 1)[-1].removeprefix("$RF$mut$u20$")
    return next((n for n in OWNERS if symbol.startswith(f"_ZN{len(n)}{n}") or head.startswith(f"{n}..")), None)


def object_functions(obj):
    """(names, body, relocations, relocation symbol names) for every function section of an object."""
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", obj, 58)
    shs = [struct.unpack_from("<IIQQQQIIQQ", obj, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    sym = next(s for s in shs if s[1] == 2)
    strs = shs[sym[6]]
    syms = []
    for i in range(sym[5] // 24):
        st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", obj, sym[4] + i * 24)
        off = strs[4] + st_name
        syms.append((obj[off:obj.index(b"\0", off)].decode("utf-8", "replace"), st_info, st_shndx, st_value, st_size))
    names = defaultdict(list)
    for name, info, shndx, value, size in syms:
        if (info & 0xF) == 2 and size and 0 < shndx < e_shnum and value == 0 and size == shs[shndx][5]:
            names[shndx].append(name)
    rela = {s[7]: s for s in shs if s[1] == 4}
    for i, found in names.items():
        sh = shs[i]
        if not sh[2] & 4:
            continue
        rels, callees = [], []
        r = rela.get(i)
        for j in range(r[5] // 24 if r else 0):
            o, info, a = struct.unpack_from("<QQq", obj, r[4] + j * 24)
            rels.append((o, info & 0xFFFFFFFF, a))
            callees.append(syms[info >> 32][0])
        yield found, obj[sh[4]:sh[4] + sh[5]], tuple(rels), tuple(callees)


def image():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == NODE, "target digest")
    text, locations, _, frames = helper["load_node115_elf"](data)
    return data, text, locations, frames, text["offset"] - text["address"]


def functions(build):
    """Every function body of all builds with its relocation shape, symbol names and relocation symbols."""
    found = defaultdict(set)
    for units in UNITS:
        objects = sorted((Path(build) / f"cgu{units}/release/deps").glob("*.o"))
        require(objects, "missing build objects")
        for path in objects:
            obj = path.read_bytes()
            if obj[:4] != b"\x7fELF":
                continue
            for names, body, rels, callees in object_functions(obj):
                pairs = sorted(zip(rels, callees))
                rels, callees = tuple(p[0] for p in pairs), tuple(p[1] for p in pairs)
                found[bytes(body), rels].update((n, units, callees) for n in names)
    return found


def allowed(rels, body):
    return all(k in (2, 4, 9, 41, 42) and body[o:o + 4] == bytes(4) for o, k, _ in rels) \
        and len(body) - 4 * len(rels) >= MIN_LITERAL


def fields(rels):
    return [dict(offset=o, width=4, kind=k, addend=a) for o, k, a in rels]


def rmp_conflict(data, shift, start, rels, callees, labels):
    """A call into one rmp::encode function landing on a node window labelled as a different one."""
    for (o, k, a), name in zip(rels, callees):
        mine = RMP.match(name)
        if k not in (2, 4) or not mine:
            continue
        p = start + o
        va = p + int.from_bytes(data[p + shift:p + shift + 4], "little", signed=True) - a
        theirs = RMP.search(labels.get(va, "") + "17h")
        if theirs and theirs.group(1) != mine.group(1):
            return True
    return False


def select(build, registry):
    data, text, locations, frames, shift = image()
    taken = sorted((w["start"], w["end"]) for w in registry["windows"] if not w["id"].startswith(PREFIX))
    labels = {w["start"]: w.get("label", "") for w in registry["windows"] if w["target"] == "node115"}
    free = defaultdict(list)
    for a, b in frames.items():
        i = bisect_left(taken, (b,))
        if not i or taken[i - 1][1] <= a:
            free[b - a].append(a)
    hits, stats = {}, Counter()
    for (body, rels), names in sorted(functions(build).items(), key=lambda kv: (kv[0][0], kv[0][1])):
        if not allowed(rels, body):
            continue
        owned = sorted((n, u) for n, u, _ in names if owner(n))
        callees = min(c for _, _, c in names)
        first = min((o for o, _, _ in rels), default=len(body))
        for a in free.get(len(body), ()):
            target = data[a + shift:a + shift + len(body)]
            if body[:first] != target[:first]:
                continue
            res = compare(body, target, fields(rels))
            if not res["relocation_qualified"]:
                continue
            if not owned:
                stats["probe or sysroot symbol"] += 1
                continue
            if helper["check_location_proof"](data, text, locations, a, fields(rels)) is None:
                stats["first-party location"] += 1
                continue
            if rmp_conflict(data, shift, a, rels, callees, labels):
                stats["rmp callee named differently in the node"] += 1
                continue
            old = hits.get(a)
            if old and old[1] != rels:
                stats["second relocation shape"] += 1
                if old[3]["raw_equal_bytes"] >= res["raw_equal_bytes"]:
                    continue
            hits[a] = body, rels, owned[0], res
    blob, offsets, records = bytearray(), {}, []
    for a, (body, rels, (symbol, units), res) in sorted(hits.items()):
        offset = offsets.setdefault(body, len(blob))
        if offset == len(blob):
            blob += body
        records.append(dict(
            id=f"{PREFIX}{a:x}", start=a, end=a + len(body), symbol=symbol, crate=owner(symbol),
            codegen_units=units, source_offset=offset, source_body_sha256=digest(body),
            target_body_sha256=digest(data[a + shift:a + shift + len(body)]),
            raw_equal_bytes=res["raw_equal_bytes"], relocations=fields(rels)))
    return bytes(blob), dict(
        target_sha256=NODE, bodies_sha256=digest(bytes(blob)), crates=OWNERS, excluded=dict(sorted(stats.items())),
        totals=dict(fdes=len(records), bytes=sum(r["end"] - r["start"] for r in records),
                    raw_equal_bytes=sum(r["raw_equal_bytes"] for r in records),
                    shapes=len({r["source_body_sha256"] for r in records})),
        records=records)


def verify(doc, blob):
    data, text, locations, frames, shift = image()
    require(doc["target_sha256"] == NODE and digest(blob) == doc["bodies_sha256"], "stored digests")
    end = 0
    for r in doc["records"]:
        a, b = r["start"], r["end"]
        require(a >= end and frames.get(a) == b, "complete disjoint FDE")
        end = b
        body, target = blob[r["source_offset"]:r["source_offset"] + b - a], data[a + shift:b + shift]
        rels = tuple((f["offset"], f["kind"], f["addend"]) for f in r["relocations"])
        require(digest(body) == r["source_body_sha256"] and digest(target) == r["target_body_sha256"], "body digest")
        require(owner(r["symbol"]) == r["crate"] and r["crate"] in OWNERS, "dependency symbol")
        require(allowed(rels, body), "relocation fields")
        require(helper["check_location_proof"](data, text, locations, a, r["relocations"]) is not None, "location")
        res = compare(body, target, r["relocations"])
        require(res["relocation_qualified"] and res["raw_equal_bytes"] == r["raw_equal_bytes"], "comparison")
    t = doc["totals"]
    require((t["fdes"], t["bytes"], t["raw_equal_bytes"]) == (
        len(doc["records"]), sum(r["end"] - r["start"] for r in doc["records"]),
        sum(r["raw_equal_bytes"] for r in doc["records"])), "totals")
    return t


def windows(doc):
    return [dict(
        id=r["id"], label=f"{r['crate']} {OWNERS[r['crate']]} {r['symbol']}", component="foundation",
        dependency="vendored-crates", target="node115", start=r["start"], end=r["end"],
        target_body_sha256=r["target_body_sha256"],
        source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=r["source_offset"],
                    length=r["end"] - r["start"], body_sha256=r["source_body_sha256"]),
        source_kind="rustc 1.95.0 ThinLTO build of rmp-serde 1.3.0 container serializers over stand-in types",
        boundary_basis="Complete .eh_frame .text FDE and complete compiler function",
        evidence=f"{REL}/census.json",
        relocations=dict(path=f"{REL}/census.json", pointer=["records", i, "relocations"])
        if r["relocations"] else None) for i, r in enumerate(doc["records"])]


def register(doc):
    """Write the shard and pin the evidence; refuse any overlap with a window of another packet."""
    path = ROOT / "research/byte-windows.json"
    index = json.loads(path.read_text(encoding="utf-8"))
    others = sorted((w["start"], w["end"], w["id"]) for w in load_registry(ROOT)["windows"]
                    if w["target"] == "node115" and not w["id"].startswith(PREFIX))
    rows = [{k: v for k, v in w.items() if v is not None} for w in windows(doc)]
    for w in rows:
        i = bisect_left(others, (w["end"],))
        require(not i or others[i - 1][1] <= w["start"], "overlap " + w["id"])
    (ROOT / SHARD).write_text(json.dumps({"schema_version": 1, "windows": rows}, separators=(",", ":")) + "\n", encoding="utf-8")
    if SHARD not in index["shards"]:
        index["shards"] = sorted(index["shards"] + [SHARD])
    for name in ("bodies.bin", "census.json"):
        index["evidence_sha256"][f"{REL}/{name}"] = digest((HERE / name).read_bytes())
    path.write_text(json.dumps(index, separators=(",", ":")) + "\n", encoding="utf-8")
    print("registered", len(rows), "windows in", SHARD)


def main(argv):
    if argv[:1] == ["--write"]:
        registry = load_registry(ROOT)
        results = [select(b, registry) for b in argv[1:]]
        require(all(r == results[0] for r in results), "builds differ")
        blob, doc = results[0]
        (HERE / "bodies.bin").write_bytes(blob)
        (HERE / "census.json").write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
        print(len(results), "identical builds;", "excluded", doc["excluded"])
    doc = json.loads((HERE / "census.json").read_bytes())
    print("verified", json.dumps(verify(doc, (HERE / "bodies.bin").read_bytes())))
    if argv[:1] == ["--register"]:
        register(doc)


if __name__ == "__main__":
    main(sys.argv[1:])
