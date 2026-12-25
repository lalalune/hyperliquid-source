"""Compare buffered-content L1Map readers of vendored-crates part 5 with unregistered complete node #115 FDEs.

census.py                          verify stored records against the authenticated capture
census.py --write BUILD [BUILD2]   select from build.sh output; BUILD2 must reproduce BUILD
"""
from bisect import bisect_left
from collections import Counter, defaultdict
from hashlib import sha256
import json
import re
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry, require  # noqa: E402

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REL = HERE.relative_to(ROOT).as_posix()
PREFIX = "node115-vendored-p05-content-rows-"
MIN_LITERAL = 36
helper = runpy.run_path(str(HERE.parent / "RE-002-i3929-serde-content-visitor-census/census.py"))
OWNERS = {"serde": "1.0.229", "serde_core": "1.0.229", "rmp-serde": "1.3.0", "serde_json": "1.0.157", "alloc": "1.95.0",
          "serde_path_to_error": "0.1.17"}
# First-party derived code reproduced by the probe: symbol fragment -> (component, label).
FIRST_PARTY = {
    "Deserialize$u20$for$u20$deps_requests..info..NodeInfoRequest$GT$11deserialize17h":
        ("info-api", "info_server NodeInfoRequest Deserialize::deserialize (internally tagged derive, tag \"type\")"),
}
# Codegen units of the probe and every crate in it.
BUILDS = ("u32",)


def digest(data):
    return sha256(data).hexdigest()


def first_party(symbol):
    """Probe function that reproduces a first-party derive of #115, or None."""
    return next((key for key in FIRST_PARTY if key in symbol), None)


def owner(symbol):
    """Crate that defines a generic function. Probe types, their derived code and drop glue earn nothing."""
    if "deps_requests" in symbol or "alt_u256" in symbol or "drop_in_place" in symbol or not symbol.startswith("_ZN"):
        return None
    size, path = re.match(r"_ZN(\d+)(.*)", symbol).groups()
    path = path[:int(size)]
    if path.startswith("_$LT$"):
        head, _, trait = path[5:].partition("$u20$as$u20$")
        head = re.sub(r"^(\$LT\$|\$RF\$|mut\$u20\$)+", "", head)
        # `impl Trait for &mut A` and `impl Trait for PhantomData<T>` belong to the crate of the trait.
        path = trait if head == "A" or head.startswith("core..") else head
    crate = path.split("..")[0].split("$")[0].replace("rmp_serde", "rmp-serde")
    return crate if crate in OWNERS else None


def image():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == NODE, "target digest")
    text, locations, _, frames = helper["load_node115_elf"](data)
    shift = text["offset"] - text["address"]
    return data, text, locations, frames, shift


def functions(build):
    """Every function body in all ThinLTO builds with its relocation shape and all symbol names."""
    found = defaultdict(set)
    for name in BUILDS:
        objects = sorted((Path(build) / f"{name}/cgu1/release/deps").glob("*.o"))
        require(bool(objects), "missing build objects")
        for path in objects:
            for names, body, rels in helper["object_functions_xindex"](path.read_bytes()):
                found[bytes(body), tuple(rels)].update((n, name) for n in names)
    return found


def allowed(rels, body):
    return all(k in (2, 4, 9, 41, 42) and body[o:o + 4] == bytes(4) for o, k, _ in rels) \
        and len(body) - 4 * len(rels) >= MIN_LITERAL


def fields(rels):
    return [dict(offset=o, width=4, kind=k, addend=a) for o, k, a in rels]


def select(build, registry):
    data, text, locations, frames, shift = image()
    taken = sorted((w["start"], w["end"]) for w in registry["windows"]
                   if not w["id"].startswith(PREFIX))
    free = defaultdict(list)
    for a, b in frames.items():
        i = bisect_left(taken, (b,))
        if not i or taken[i - 1][1] <= a:
            free[b - a].append(a)
    hits, stats = {}, Counter()
    for (body, rels), names in sorted(functions(build).items(), key=lambda kv: (kv[0][0], kv[0][1])):
        owned = sorted((n, u) for n, u in names if owner(n) or first_party(n))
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
            if not first_party(owned[0][0]) and \
                    helper["check_location_proof"](data, text, locations, a, fields(rels)) is None:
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
            id=f"{PREFIX}{a:x}", start=a, end=a + len(body), symbol=symbol, crate=owner(symbol) or "first-party",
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
    end = 0
    for r in doc["records"]:
        a, b = r["start"], r["end"]
        require(a >= end and frames.get(a) == b, "complete disjoint FDE")
        end = b
        require(r["id"] == f"{PREFIX}{a:x}", "record id")
        body, target = blob[r["source_offset"]:r["source_offset"] + b - a], data[a + shift:b + shift]
        rels = tuple((f["offset"], f["kind"], f["addend"]) for f in r["relocations"])
        require(digest(body) == r["source_body_sha256"] and digest(target) == r["target_body_sha256"], "body digest")
        require(allowed(rels, body), "relocation fields")
        if r["crate"] == "first-party":
            require(first_party(r["symbol"]) and not owner(r["symbol"]), "first-party symbol")
        else:
            require(owner(r["symbol"]) == r["crate"] and r["crate"] in OWNERS, "dependency symbol")
            require(helper["check_location_proof"](data, text, locations, a, r["relocations"]) is not None, "location")
        res = compare(body, target, r["relocations"])
        require(res["relocation_qualified"] and res["raw_equal_bytes"] == r["raw_equal_bytes"], "comparison")
    t = doc["totals"]
    require((t["fdes"], t["bytes"], t["raw_equal_bytes"]) == (
        len(doc["records"]), sum(r["end"] - r["start"] for r in doc["records"]),
        sum(r["raw_equal_bytes"] for r in doc["records"])), "totals")
    return t


def tags(r):
    if r["crate"] == "first-party":
        component, label = FIRST_PARTY[first_party(r["symbol"])]
        return dict(label=label, component=component,
                    source_kind="rustc 1.95.0 ThinLTO build of a first-party serde derive (probe enum, #115 names)")
    return dict(label=f"{r["crate"]} {OWNERS[r["crate"]]} {r["symbol"]}", component="foundation",
                dependency="rust-alloc" if r["crate"] == "alloc" else "vendored-crates",
                source_kind="rustc 1.95.0 ThinLTO build of vendored serde, rmp-serde, serde_json and serde_path_to_error")


def windows(doc):
    return [dict(
        id=r["id"], label=tags(r)["label"], component=tags(r)["component"],
        **({"dependency": tags(r)["dependency"]} if "dependency" in tags(r) else {}),
        target="node115", start=r["start"], end=r["end"],
        target_body_sha256=r["target_body_sha256"],
        source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=r["source_offset"],
                    length=r["end"] - r["start"], body_sha256=r["source_body_sha256"]),
        source_kind=tags(r)["source_kind"],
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
        (HERE / "census.json").write_text(json.dumps(doc, separators=(",", ":")) + "\n")
        print(len(results), "identical builds;", "excluded", doc["excluded"])
    doc = json.loads((HERE / "census.json").read_bytes())
    print("verified", json.dumps(verify(doc, (HERE / "bodies.bin").read_bytes())))


if __name__ == "__main__":
    main(sys.argv[1:])
