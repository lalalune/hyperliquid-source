"""Compare tokio task harness instantiations with unregistered complete node #115 FDEs.

census.py                          verify stored records against the authenticated capture
census.py --write BUILD [BUILD2]   select from build.sh output; BUILD2 must reproduce BUILD
census.py --previous               archive the registered unmatched candidates at the stored extents

A complete FDE that the registry holds only as an unmatched same-extent candidate stays available. Its
record keeps the registered id, and previous.json keeps the replaced row.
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
from byte_progress import compare, load_coverage, load_registry, require  # noqa: E402

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REL = HERE.relative_to(ROOT).as_posix()
PREFIX = "node115-deps-wave-tasks-"
MIN_LITERAL = 36
helper = runpy.run_path(str(HERE.parent / "RE-002-i3929-serde-content-visitor-census/census.py"))
OWNERS = {"tokio": "1.53.1"}
# Future style, then the number of codegen units tokio itself is split into.
BUILDS = ("structs2", "blocks2", "blocks16")


def digest(data):
    return sha256(data).hexdigest()


def owner(symbol):
    """Dependency that owns a symbol. Probe types, sysroot functions and bare sysroot glue earn nothing."""
    if "deps_tasks" in symbol or not symbol.startswith("_ZN"):
        return None
    if "drop_in_place" in symbol:
        return "tokio" if "tokio.." in symbol else None
    head = symbol.split("$LT$", 1)[-1].removeprefix("$RF$mut$u20$")
    return "tokio" if symbol.startswith("_ZN5tokio") or head.startswith("tokio..") else None


def image():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == NODE, "target digest")
    text, locations, _, frames = helper["load_node115_elf"](data)
    shift = text["offset"] - text["address"]
    return data, text, locations, frames, shift


def previous():
    path = HERE / "previous.json"
    return {(w["start"], w["end"]): w for w in json.loads(path.read_bytes())["rows"]} if path.exists() else {}


def archive(doc):
    """Rows at stored extents whose own comparison fails outside the relocation fields."""
    components = json.loads((ROOT / "research/components.json").read_bytes())["components"]
    failed = {w["id"] for w in load_coverage(ROOT, "research/byte-windows.json", components)["windows"]
              if not w["relocation_qualified"]}
    extents = {(r["start"], r["end"]) for r in doc["records"]}
    return [w for w in sorted(load_registry(ROOT)["windows"], key=lambda w: w["start"])
            if w["id"] in failed and (w["start"], w["end"]) in extents]


def functions(build):
    """Every function body in all ThinLTO builds with its relocation shape and all symbol names."""
    found = defaultdict(set)
    for name in BUILDS:
        objects = sorted((Path(build) / f"{name}/cgu1/release/deps").glob("*.o"))
        require(objects, "missing build objects")
        for path in objects:
            for names, body, rels in helper["object_functions_xindex"](path.read_bytes()):
                found[bytes(body), tuple(rels)].update((n, name) for n in names)
    return found


def allowed(rels, body):
    return all(k in (2, 4, 9, 22, 23, 41, 42) and body[o:o + 4] == bytes(4) for o, k, _ in rels) \
        and len(body) - 4 * len(rels) >= MIN_LITERAL


def fields(rels):
    """Relocation fields; the linker rewrites initial-exec TLS loads (kind 22) to immediates."""
    return [dict(offset=o, width=4, kind=k, addend=a, **({"relaxation": "gottpoff-ie-le"} if k == 22 else {}))
            for o, k, a in rels]


def select(build, registry):
    data, text, locations, frames, shift = image()
    replaced = previous()
    taken = sorted((w["start"], w["end"]) for w in registry["windows"]
                   if not w["id"].startswith(PREFIX) and (w["start"], w["end"]) not in replaced)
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
        first = min((o - 3 * (k == 22) for o, k, _ in rels), default=len(body))
        for a in free.get(len(body), ()):
            target = data[a + shift:a + shift + len(body)]
            if body[:first] != target[:first]:
                continue
            try:
                res = compare(body, target, fields(rels))
            except ValueError:  # the target has no such TLS rewrite here
                continue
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
            hits[a] = body, rels, owned[0], res
    blob, offsets, records = bytearray(), {}, []
    for a, (body, rels, (symbol, name), res) in sorted(hits.items()):
        offset = offsets.setdefault(body, len(blob))
        if offset == len(blob):
            blob += body
        records.append(dict(
            id=replaced.get((a, a + len(body)), {"id": f"{PREFIX}{a:x}"})["id"],
            start=a, end=a + len(body), symbol=symbol, crate=owner(symbol),
            build=name, source_offset=offset, source_body_sha256=digest(body),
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
    end, old = 0, previous()
    for r in doc["records"]:
        a, b = r["start"], r["end"]
        require(a >= end and frames.get(a) == b, "complete disjoint FDE")
        end = b
        row = old.get((a, b))
        require(r["id"] == (row["id"] if row else f"{PREFIX}{a:x}"), "record id")
        require(not row or row["target_body_sha256"] == r["target_body_sha256"], "replaced row")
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
    old = {k: i for i, k in enumerate(previous())}
    rows = [dict(
        id=r["id"], label=f"{r['crate']} {OWNERS[r['crate']]} {r['symbol']}", component="foundation",
        dependency="vendored-crates", target="node115", start=r["start"], end=r["end"],
        target_body_sha256=r["target_body_sha256"],
        source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=r["source_offset"],
                    length=r["end"] - r["start"], body_sha256=r["source_body_sha256"]),
        source_kind="rustc 1.95.0 ThinLTO build of vendored tokio",
        boundary_basis="Complete .eh_frame .text FDE and complete compiler function",
        evidence=f"{REL}/census.json",
        relocations=dict(path=f"{REL}/census.json", pointer=["records", i, "relocations"])
        if r["relocations"] else None) for i, r in enumerate(doc["records"])]
    for w in rows:
        if (w["start"], w["end"]) in old:
            w["prior_candidate"] = dict(path=f"{REL}/previous.json", pointer=["rows", old[w["start"], w["end"]]])
    return rows


def main(argv):
    if argv == ["--previous"]:
        rows = archive(json.loads((HERE / "census.json").read_bytes()))
        (HERE / "previous.json").write_text(json.dumps(dict(rows=rows), separators=(",", ":"), sort_keys=True) + "\n")
        print("archived", len(rows), "unmatched candidates,", sum(w["end"] - w["start"] for w in rows), "bytes")
        return
    if argv[:1] == ["--write"]:
        registry = load_registry(ROOT)
        results = [select(b, registry) for b in argv[1:]]
        require(all(r == results[0] for r in results), "builds differ")
        blob, doc = results[0]
        (HERE / "bodies.bin").write_bytes(blob)
        (HERE / "census.json").write_text(json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n")
        print(len(results), "identical builds;", "excluded", doc["excluded"])
    doc = json.loads((HERE / "census.json").read_bytes())
    print("verified", json.dumps(verify(doc, (HERE / "bodies.bin").read_bytes()), sort_keys=True))


if __name__ == "__main__":
    main(sys.argv[1:])
