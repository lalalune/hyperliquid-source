"""Compare serde_json and rmp-serde codec instantiations with unregistered complete node #115 FDEs.

census.py                          verify stored records against the authenticated capture
census.py --write BUILD [BUILD2]   select from build.sh output; BUILD2 must reproduce BUILD
"""
from bisect import bisect_left
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry, require  # noqa: E402

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REL = HERE.relative_to(ROOT).as_posix()
PREFIX = "node115-deps-wave-codec-"
MIN_LITERAL = 36
# #11364: these three Result drops tail-call 0x3f3b450, the drop of the Peer tuple in decode.rs. Among the
# instances with their body, the Peer instance also has their unwind record, so it names them.
PEER = ({0x3f1b650, 0x3f219a0, 0x3f25bd0}, "$LP$alloc..string..String$C$alloc..string..String$C$core..option..Option")
helper = runpy.run_path(str(HERE.parent / "RE-002-i3929-serde-content-visitor-census/census.py"))
OWNERS = {"serde": "1.0.229", "serde_core": "1.0.229", "serde_json": "1.0.154", "rmp_serde": "1.3.0"}


def digest(data):
    return sha256(data).hexdigest()


def owner(symbol):
    """Dependency that owns a symbol. Probe types and bare sysroot glue earn nothing."""
    if "codec_" in symbol or not symbol.startswith("_ZN"):
        return None
    glue = "drop_in_place" in symbol
    names = [n for n in OWNERS if f"{len(n)}{n}" in symbol or f"{n}.." in symbol]
    if glue:
        return max(names, key=len) if names else None
    for n in sorted(OWNERS, key=len, reverse=True):
        head = symbol.split("$LT$", 1)[-1].removeprefix("$RF$mut$u20$")
        if symbol.startswith(f"_ZN{len(n)}{n}") or head.startswith(f"{n}..") \
                or symbol.startswith("_ZN59_$LT$$RF$mut$u20$A$u20$as$u20$serde_core..") and n == "serde_core":
            return n
    return None


def image():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == NODE, "target digest")
    text, locations, _, frames = helper["load_node115_elf"](data)
    shift = text["offset"] - text["address"]
    return data, text, locations, frames, shift


def functions(build):
    """Every function body in both ThinLTO builds with its relocation shape and all symbol names."""
    found = defaultdict(set)
    for units in (16, 1):
        objects = sorted((Path(build) / f"cgu{units}/release/deps").glob("*.o"))
        require(objects, "missing build objects")
        for path in objects:
            for names, body, rels in helper["object_functions_xindex"](path.read_bytes()):
                found[bytes(body), tuple(rels)].update((n, units) for n in names)
    return found


def allowed(rels, body):
    return all(k in (2, 4, 9, 41, 42) and body[o:o + 4] == bytes(4) for o, k, _ in rels) \
        and len(body) - 4 * len(rels) >= MIN_LITERAL


def fields(rels):
    return [dict(offset=o, width=4, kind=k, addend=a) for o, k, a in rels]


def select(build, registry):
    data, text, locations, frames, shift = image()
    taken = sorted((w["start"], w["end"]) for w in registry["windows"] if not w["id"].startswith(PREFIX))
    free = defaultdict(list)
    for a, b in frames.items():
        i = bisect_left(taken, (b,))
        if not i or taken[i - 1][1] <= a:
            free[b - a].append(a)
    hits, stats = {}, Counter()
    for (body, rels), names in sorted(functions(build).items(), key=lambda kv: (kv[0][0], kv[0][1])):
        owned = sorted((n, u) for n, u in names if owner(n))
        if not allowed(rels, body):
            continue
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
            old = hits.get(a)
            if old and old[1] != rels:
                stats["second relocation shape"] += 1
                if old[3]["raw_equal_bytes"] >= res["raw_equal_bytes"]:
                    continue
            pick = [n for n in owned if a in PEER[0] and PEER[1] in n[0]]
            hits[a] = body, rels, (pick or owned)[0], res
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
        source_kind="rustc 1.95.0 single-crate ThinLTO build of vendored serde crates",
        boundary_basis="Complete .eh_frame .text FDE and complete compiler function",
        evidence=f"{REL}/census.json",
        relocations=dict(path=f"{REL}/census.json", pointer=["records", i, "relocations"])
        if r["relocations"] else None) for i, r in enumerate(doc["records"])]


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


if __name__ == "__main__":
    main(sys.argv[1:])
