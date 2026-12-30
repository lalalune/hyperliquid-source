"""Compare the RE-002-node115-deps-wave-deployments probe with the three #115 content decoders of scope.tsv.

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
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry, require  # noqa: E402

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REL = HERE.relative_to(ROOT).as_posix()
PREFIX = "node115-deps-wave-annotation-"
MIN_LITERAL = 36
helper = runpy.run_path(str(HERE.parent / "RE-002-i3929-serde-content-visitor-census/census.py"))
OWNERS = {"serde": "1.0.229", "serde_core": "1.0.229", "rmp-serde": "1.3.0", "serde_json": "1.0.157", "alloc": "1.95.0"}
# Codegen units of the probe and every crate in it.
BUILDS = ("u16", "u8", "u2")


def digest(data):
    return sha256(data).hexdigest()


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


def scope():
    rows = (HERE / "scope.tsv").read_text(encoding="utf-8").splitlines()[1:]
    return {int(a, 16): int(b, 16) for a, b, _ in (r.split("\t") for r in rows)}


def pointers(data):
    """Relocated pointers of .rela.dyn and a reader of loaded bytes."""
    count, at = int.from_bytes(data[60:62], "little"), int.from_bytes(data[40:48], "little")
    table = [struct.unpack_from("<IIQQQQIIQQ", data, at + 64 * i) for i in range(count)]
    slots = {}
    for _, kind, _, _, offset, size, *_ in table:
        if kind == 4:
            for where, info, addend in struct.iter_unpack("<QQq", data[offset:offset + size]):
                if info & 0xffffffff == 8:
                    slots[where] = addend
    loaded = [(a, a + n, o - a) for _, kind, _, a, o, n, *_ in table if a and kind == 1]

    def read(address, length):
        for a, b, shift in loaded:
            if a <= address and address + length <= b:
                return data[address + shift:address + shift + length]
        return b""
    return slots, read


def named(data, shift, slots, read, start, rels):
    """Type names the target function refers to: `struct X with N elements` behind a {pointer, length} pair."""
    found = set()
    for offset, kind, addend in rels:
        if kind != 2:
            continue
        at = start + offset
        pair = at + int.from_bytes(data[at + shift:at + shift + 4], "little", signed=True) - addend
        if pair in slots:
            size = int.from_bytes(read(pair + 8, 8), "little")
            text = read(slots[pair], size) if size < 200 else b""
            if re.fullmatch(rb"(tuple )?struct (variant )?[\w:]+ with \d+ elements?", text):
                found.add(text.decode())
    return sorted(found)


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
    wanted, (slots, read) = scope(), pointers(data)
    require(all(frames.get(a) == b for a, b in wanted.items()), "scope rows are complete FDEs")
    free = defaultdict(list)
    for a, b in wanted.items():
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
            hits[a] = body, rels, owned[0], res
    blob, offsets, records = bytearray(), {}, []
    for a, (body, rels, (symbol, name), res) in sorted(hits.items()):
        offset = offsets.setdefault(body, len(blob))
        if offset == len(blob):
            blob += body
        records.append(dict(
            id=f"{PREFIX}{a:x}", start=a, end=a + len(body), symbol=symbol, crate=owner(symbol),
            build=name, source_offset=offset, source_body_sha256=digest(body),
            target_body_sha256=digest(data[a + shift:a + shift + len(body)]),
            raw_equal_bytes=res["raw_equal_bytes"], target_names=named(data, shift, slots, read, a, rels),
            relocations=fields(rels)))
    return bytes(blob), dict(
        target_sha256=NODE, bodies_sha256=digest(bytes(blob)), crates=OWNERS, excluded=dict(sorted(stats.items())),
        totals=dict(fdes=len(records), bytes=sum(r["end"] - r["start"] for r in records),
                    raw_equal_bytes=sum(r["raw_equal_bytes"] for r in records),
                    shapes=len({r["source_body_sha256"] for r in records})),
        records=records)


def verify(doc, blob):
    data, text, locations, frames, shift = image()
    require(doc["target_sha256"] == NODE and digest(blob) == doc["bodies_sha256"], "stored digests")
    end, wanted, (slots, read) = 0, scope(), pointers(data)
    for r in doc["records"]:
        a, b = r["start"], r["end"]
        require(a >= end and frames.get(a) == b == wanted.get(a), "complete disjoint FDE in scope")
        end = b
        require(r["id"] == f"{PREFIX}{a:x}", "record id")
        body, target = blob[r["source_offset"]:r["source_offset"] + b - a], data[a + shift:b + shift]
        rels = tuple((f["offset"], f["kind"], f["addend"]) for f in r["relocations"])
        require(digest(body) == r["source_body_sha256"] and digest(target) == r["target_body_sha256"], "body digest")
        require(owner(r["symbol"]) == r["crate"] and r["crate"] in OWNERS, "dependency symbol")
        require(allowed(rels, body), "relocation fields")
        require(named(data, shift, slots, read, a, rels) == r["target_names"], "target type names")
        require(helper["check_location_proof"](data, text, locations, a, r["relocations"]) is not None, "location")
        res = compare(body, target, r["relocations"])
        require(res["relocation_qualified"] and res["raw_equal_bytes"] == r["raw_equal_bytes"], "comparison")
    names = defaultdict(set)
    for r in doc["records"]:
        names[r["source_body_sha256"]].add(tuple(r["target_names"]))
    require(all(len(v) == 1 for v in names.values()), "copies of one body refer to one type name")
    t = doc["totals"]
    require((t["fdes"], t["bytes"], t["raw_equal_bytes"]) == (
        len(doc["records"]), sum(r["end"] - r["start"] for r in doc["records"]),
        sum(r["raw_equal_bytes"] for r in doc["records"])), "totals")
    return t


def windows(doc):
    return [dict(
        id=r["id"], label=" ".join([r["crate"], OWNERS[r["crate"]], r["symbol"]] + [f"[{n}]" for n in r["target_names"]]), component="foundation",
        dependency="rust-alloc" if r["crate"] == "alloc" else "vendored-crates", target="node115", start=r["start"], end=r["end"],
        target_body_sha256=r["target_body_sha256"],
        source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=r["source_offset"],
                    length=r["end"] - r["start"], body_sha256=r["source_body_sha256"]),
        source_kind="rustc 1.95.0 ThinLTO build of vendored serde, rmp-serde and serde_json",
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
