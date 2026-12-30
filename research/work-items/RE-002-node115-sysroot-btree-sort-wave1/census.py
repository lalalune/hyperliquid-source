"""Compare zero-dep rust-alloc / rust-core BTree and slice::sort builds with unregistered node #115 FDEs.

census.py                              verify stored records against the authenticated capture
census.py --self-test                  verify stored records and run 5 negative corruption controls
census.py --write BUILD [BUILD2]       select from build.sh output; BUILD2 must reproduce BUILD
census.py --register                   write shard and register it in research/byte-windows.json
"""
from bisect import bisect_left
from collections import Counter, defaultdict
import copy
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry, require  # noqa: E402

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REL = HERE.relative_to(ROOT).as_posix()
SHARD_REL = "research/byte-windows/dep-sysroot-btree-sort-w1.json"
PREFIX = "node115-sysroot-btree-sort-w1-"
MIN_LITERAL = 36
helper = runpy.run_path(str(HERE.parent / "RE-002-i3929-serde-content-visitor-census/census.py"))
OWNERS = {"alloc": "1.95.0", "core": "1.95.0"}
BUILDS = ("mega", "sort_u2", "sort_u16")


def digest(data):
    return sha256(data).hexdigest()


def owner(symbol):
    if (
        "probe_mega" in symbol
        or "probe_sort" in symbol
        or "sysroot_btree" in symbol
        or "drop_in_place" in symbol
        or not symbol.startswith("_ZN")
    ):
        return None
    m = re.match(r"_ZN(\d+)(.*)", symbol)
    if not m:
        return None
    size, path = m.groups()
    path = path[: int(size)]
    if path.startswith("_$LT$"):
        head, _, trait = path[5:].partition("$u20$as$u20$")
        head = re.sub(r"^(\$LT\$|\$RF\$|mut\$u20\$)+", "", head)
        path = trait if head == "A" or head.startswith("core..") else head
    crate = path.split("..")[0].split("$")[0]
    return crate if crate in OWNERS else None


def image():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == NODE, "target digest")
    text, locations, _, frames = helper["load_node115_elf"](data)
    shift = text["offset"] - text["address"]
    return data, text, locations, frames, shift


def functions(build):
    found = defaultdict(set)
    for name in BUILDS:
        objects = sorted((Path(build) / f"{name}/cgu1/release/deps").glob("*.o"))
        require(objects, f"missing build objects for {name}")
        for path in objects:
            for names, body, rels in helper["object_functions_xindex"](path.read_bytes()):
                found[bytes(body), tuple(rels)].update((n, name) for n in names)
    return found


def allowed(rels, body):
    return (
        all(k in (2, 4, 9, 41, 42) and body[o : o + 4] == bytes(4) for o, k, _ in rels)
        and len(body) - 4 * len(rels) >= MIN_LITERAL
    )


def fields(rels):
    return [dict(offset=o, width=4, kind=k, addend=a) for o, k, a in rels]


def select(build, registry):
    data, text, locations, frames, shift = image()
    taken = sorted(
        (w["start"], w["end"])
        for w in registry["windows"]
        if not w["id"].startswith(PREFIX)
    )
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
            target = data[a + shift : a + shift + len(body)]
            if body[:first] != target[:first]:
                continue
            res = compare(body, target, fields(rels))
            if not res["relocation_qualified"] or res.get("relaxations", 0) != 0:
                continue
            if not owned:
                stats["probe or non-sysroot symbol"] += 1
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
        records.append(
            dict(
                id=f"{PREFIX}{a:x}",
                start=a,
                end=a + len(body),
                symbol=symbol,
                crate=owner(symbol),
                build=name,
                source_offset=offset,
                source_body_sha256=digest(body),
                target_body_sha256=digest(data[a + shift : a + shift + len(body)]),
                raw_equal_bytes=res["raw_equal_bytes"],
                relocations=fields(rels),
            )
        )
    return bytes(blob), dict(
        target_sha256=NODE,
        bodies_sha256=digest(bytes(blob)),
        crates=OWNERS,
        excluded=dict(sorted(stats.items())),
        totals=dict(
            fdes=len(records),
            bytes=sum(r["end"] - r["start"] for r in records),
            raw_equal_bytes=sum(r["raw_equal_bytes"] for r in records),
            shapes=len({r["source_body_sha256"] for r in records}),
        ),
        records=records,
    )


def verify(doc, blob):
    data, text, locations, frames, shift = image()
    require(doc["target_sha256"] == NODE and digest(blob) == doc["bodies_sha256"], "stored digests")
    end = 0
    for r in doc["records"]:
        a, b = r["start"], r["end"]
        require(a >= end and frames.get(a) == b, "complete disjoint FDE")
        end = b
        require(r["id"] == f"{PREFIX}{a:x}", "record id")
        body = blob[r["source_offset"] : r["source_offset"] + b - a]
        target = data[a + shift : b + shift]
        rels = tuple((f["offset"], f["kind"], f["addend"]) for f in r["relocations"])
        require(digest(body) == r["source_body_sha256"] and digest(target) == r["target_body_sha256"], "body digest")
        require(owner(r["symbol"]) == r["crate"] and r["crate"] in OWNERS, "dependency symbol")
        require(allowed(rels, body), "relocation fields")
        require(helper["check_location_proof"](data, text, locations, a, r["relocations"]) is not None, "location")
        res = compare(body, target, r["relocations"])
        require(
            res["relocation_qualified"]
            and res.get("relaxations", 0) == 0
            and res["raw_equal_bytes"] == r["raw_equal_bytes"],
            "comparison",
        )
    t = doc["totals"]
    require(
        (t["fdes"], t["bytes"], t["raw_equal_bytes"])
        == (
            len(doc["records"]),
            sum(r["end"] - r["start"] for r in doc["records"]),
            sum(r["raw_equal_bytes"] for r in doc["records"]),
        ),
        "totals",
    )
    return t


def windows(doc):
    return [
        dict(
            id=r["id"],
            label=f"{r['crate']} {OWNERS[r['crate']]} {r['symbol']}",
            component="foundation",
            dependency=f"rust-{r['crate']}",
            target="node115",
            start=r["start"],
            end=r["end"],
            target_body_sha256=r["target_body_sha256"],
            source=dict(
                path=f"{REL}/bodies.bin",
                encoding="binary",
                offset=r["source_offset"],
                length=r["end"] - r["start"],
                body_sha256=r["source_body_sha256"],
            ),
            source_kind="rustc 1.95.0 zero-external-dep ThinLTO sysroot rebuild",
            boundary_basis="Complete #115 .eh_frame .text FDE and complete post-ThinLTO compiler function",
            evidence=f"{REL}/census.json",
            relocations=dict(path=f"{REL}/census.json", pointer=["records", i, "relocations"])
            if r["relocations"]
            else None,
        )
        for i, r in enumerate(doc["records"])
    ]


def register(doc):
    shard_path = ROOT / SHARD_REL
    shard_doc = dict(schema_version=1, windows=windows(doc))
    shard_path.write_text(json.dumps(shard_doc, indent=2) + "\n", encoding="utf-8")
    reg_path = ROOT / "research/byte-windows.json"
    reg = json.loads(reg_path.read_text(encoding="utf-8"))
    for fname in ("census.json", "bodies.bin"):
        reg["evidence_sha256"][f"{REL}/{fname}"] = digest((HERE / fname).read_bytes())
    if SHARD_REL not in reg["shards"]:
        reg["shards"].append(SHARD_REL)
    reg_path.write_text(json.dumps(reg, indent=2) + "\n", encoding="utf-8")
    return len(shard_doc["windows"])


def self_test(doc, blob):
    verify(doc, blob)
    bad_blob = bytearray(blob)
    bad_blob[0] ^= 0xFF
    try:
        verify(doc, bytes(bad_blob))
    except (ValueError, SystemExit):
        pass
    else:
        raise AssertionError("corrupted body byte was not rejected")
    bad = copy.deepcopy(doc)
    bad["records"][0]["target_body_sha256"] = "0" * 64
    try:
        verify(bad, blob)
    except (ValueError, SystemExit):
        pass
    else:
        raise AssertionError("corrupted target digest was not rejected")
    bad = copy.deepcopy(doc)
    bad["records"][0]["symbol"] = "_ZN10probe_mega4main17h0000000000000000E"
    try:
        verify(bad, blob)
    except (ValueError, SystemExit):
        pass
    else:
        raise AssertionError("probe symbol was not rejected")
    bad = copy.deepcopy(doc)
    bad["records"].insert(1, copy.deepcopy(bad["records"][0]))
    try:
        verify(bad, blob)
    except (ValueError, SystemExit):
        pass
    else:
        raise AssertionError("overlapping FDE was not rejected")
    bad = copy.deepcopy(doc)
    bad["totals"]["bytes"] += 1
    try:
        verify(bad, blob)
    except (ValueError, SystemExit):
        pass
    else:
        raise AssertionError("tampered totals were not rejected")
    return 5


def main(argv):
    if argv[:1] == ["--write"]:
        builds = [a for a in argv[1:] if not a.startswith("--")]
        registry = load_registry(ROOT)
        results = [select(b, registry) for b in builds]
        require(all(r == results[0] for r in results), "builds differ")
        blob, doc = results[0]
        (HERE / "bodies.bin").write_bytes(blob)
        (HERE / "census.json").write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
        print(len(results), "identical builds;", "excluded", doc["excluded"])
    doc = json.loads((HERE / "census.json").read_bytes())
    blob = (HERE / "bodies.bin").read_bytes()
    if "--register" in argv:
        n = register(doc)
        print("registered", n, "windows in", SHARD_REL)
    if "--self-test" in argv:
        c = self_test(doc, blob)
        print("self-test passed:", c, "negative controls rejected")
    print("verified", json.dumps(verify(doc, blob)))


if __name__ == "__main__":
    main(sys.argv[1:])
