"""Match rmp-serde generics of the Action / VoteGlobalAction MessagePack writers (L1Map pair sequences) with #115.

Without arguments: replay bodies.bin and records.json against the target (no compiler needed).
--build DIR   compile harness/ into the new directory DIR and search every uncompared #115 function.
--write       with --build: store bodies.bin and records.json.
--control     with --build: either = keep the shared crate's Either iterator; no-layout = skip the LAYOUT corrections.
--register    add the windows nobody else has registered (idempotent).
Compared: code of published crates (rmp-serde, serde_core) instantiated for the repository's Action types.
The build copies src/node115-alt-trading-action-serialize into DIR/act and replaces its L1Map iterator
(Either of a mapped VecDeque iterator and a BTreeMap iterator) by one enum matched inside next(),
and applies the LAYOUT corrections (an UnvalidatedCollection value, a ScalarKind key, two Hip3DeployAction L1Maps).
"""
import argparse
import bisect
import collections
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, load_registry, require  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "re010_serializers", ROOT / "research/work-items/RE-010-alt-action-serializers/rebuild.py")
R = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(R)
SHARD = "research/byte-windows/dep-vendored-crates-06.json"
PREFIX = "node115-i3929-" + HERE.name.split("i3929-")[1] + "-"
MIN_FIXED = 128  # bytes outside relocations, as RE-010 requires for a library generic


def owner(symbol):
    """Published crate that owns a compiled function, or None for harness and sysroot code."""
    inner = symbol.lstrip("_ZN0123456789").replace("$LT$", "").replace("$RF$mut$u20$", "").lstrip("_")
    for text, crate in (("rmp_serde..", "rmp-serde"), ("rmp_serde", "rmp-serde"), ("serde_core", "serde_core")):
        if inner.startswith(text):
            return crate
    return None


CONTROLS = {"either": ("", None), "no-layout": ("", None)}
CRATE = ROOT / "src/node115-alt-trading-action-serialize"
EITHER_START = "/// One of two iterators over the same items."
EITHER_END = "impl<K: Serialize, V: Serialize> Serialize for L1Map"
MATCHED_ITERATOR = (HERE / "iterator.rs").read_text(encoding="utf-8")
COPY = "harness/actc"  # inside the workspace: cargo then hashes its relative path, not DIR
LAYOUT = [  # (file, text in the shared crate, text in the build copy), each text found exactly once
    ("types.rs", "liquidator_to_assets: Option<L1Map<Address, BTreeSet<Asset>>>,",
     "liquidator_to_assets: Option<L1Map<Address, crate::unvalidated::UnvalidatedCollection<BTreeSet<Asset>>>>,"),
    ("vote_global.rs", "s: UnvalidatedMap<Index, UnvalidatedReferenceOracleConfigChange>,",
     "s: UnvalidatedMap<ScalarKind, UnvalidatedReferenceOracleConfigChange>,"),
    ("deploy.rs", "SetMarginModes(UnvalidatedVec<(Coin, MarginMode)>),",
     "SetMarginModes(crate::unvalidated::UnvalidatedMap<Coin, MarginMode>),"),
    ("deploy.rs", "SetOpenInterestCaps(UnvalidatedVec<(Coin, u64)>),",
     "SetOpenInterestCaps(crate::unvalidated::UnvalidatedMap<Coin, Option<u64>>),"),
]
VARIANTS = {"a": 2, "b": 3, "c": 4}  # LAYOUT corrections per build; the third moves functions between codegen units
SCALAR_KIND = (HERE / "scalar_kind.rs").read_text(encoding="utf-8")


def prepare(directory, control, corrections):
    """Copy the harness and the action crate below DIR; repository-relative paths become absolute."""
    import shutil
    shutil.copytree(HERE / "harness", directory / "harness")
    shutil.copytree(CRATE / "src", directory / COPY / "src")
    toml = (CRATE / "Cargo.toml").read_text(encoding="utf-8").replace('"../', '"' + str(ROOT / "src") + "/")
    toml = toml.split("[profile.release]")[0].replace(chr(10) + "[workspace]" + chr(10), chr(10))  # a member now
    (directory / COPY / "Cargo.toml").write_text(toml, encoding="utf-8")
    top = directory / "harness/Cargo.toml"
    top.write_text(top.read_text(encoding="utf-8").replace('"../../../../src/', '"' + str(ROOT / "src") + "/"), encoding="utf-8")
    if control != "no-layout":
        for name, old, new in LAYOUT[:corrections]:
            path = directory / COPY / "src" / name
            text = path.read_text(encoding="utf-8")
            require(text.count(old) == 1, "layout anchor moved: " + old)
            path.write_text(text.replace(old, new), encoding="utf-8")
        path = directory / COPY / "src/vote_global.rs"
        path.write_text(path.read_text(encoding="utf-8") + chr(10) + SCALAR_KIND, encoding="utf-8")
    if control != "either":
        types = directory / COPY / "src/types.rs"
        text = types.read_text(encoding="utf-8")
        require(text.count(EITHER_START) == 1 and text.count(EITHER_END) == 1, "L1Map iterator anchor moved")
        a, b = text.index(EITHER_START), text.index(EITHER_END)
        types.write_text(text[:a] + MATCHED_ITERATOR + chr(10) + text[b:], encoding="utf-8")


def build(directory, control=None):
    """Compiled functions of both VARIANTS, each resolved against its own objects."""
    require(not directory.exists() or not any(directory.iterdir()), f"{directory} must be new or empty")
    return [f for name, corrections in VARIANTS.items() for f in build_one(directory / name, control, corrections)]


def build_one(directory, control, corrections):
    directory.mkdir(parents=True, exist_ok=True)
    directory = directory.resolve()
    prepare(directory, control, corrections)
    env = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_TARGET_DIR=str(directory / "target"))
    flags, units = CONTROLS.get(control, ("", None))
    env["RUSTFLAGS"] = " ".join(["-C save-temps", flags]).strip()
    if units:
        env["CARGO_PROFILE_RELEASE_CODEGEN_UNITS"] = units
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--target", R.TRIPLE,
                    "--manifest-path", str(directory / "harness/Cargo.toml")], check=True, env=env)
    functions, shared = {}, {}
    for path in sorted((directory / "target").glob(R.TRIPLE + "/release/deps/*.o")):
        if path.read_bytes()[:4] != bytes([127]) + b"ELF":
            continue
        found, data = R.read_object(path)
        shared.update(data)
        for name, body, fields in found:
            functions.setdefault((name, body), (name, body, fields))
    ordered = sorted(functions.values(), key=lambda f: (R.short(f[0]), f[1], f[0]))
    return [(n, b, [(f, shared.get(w[1], w) if w[0] == "symbol" and f["kind"] == R.PC32 else w) for f, w in fs])
            for n, b, fs in ordered]


def agrees(image, start, body, fields):
    """Whole extent, every byte outside relocations, checkable referents, one address per source symbol."""
    if image.ends.get(start) != start + len(body):
        return False
    target = image.body(start)
    masked = {f["offset"] + i for f, _ in fields for i in range(4)}
    if len(body) - len(masked) < MIN_FIXED or any(target[i] != body[i] for i in range(len(body)) if i not in masked):
        return False
    places = collections.defaultdict(set)
    for f, w in fields:
        if R.refers(image, start, f["offset"], w) is False:
            return False
        if w[0] == "symbol":
            places[w[1], f["kind"]].add(image.operand(start, f["offset"]))
    return all(len(v) == 1 for v in places.values())


def covered(taken, start, end):
    i = bisect.bisect_right(taken, (start, 1 << 62))
    return bool((i and taken[i - 1][1] > start) or (i < len(taken) and taken[i][0] < end))


def is_copy(window):
    """Automatic exact or differing-callee copy entry, which a compiled-from-source window replaces."""
    return "-xcopy-" in window["id"] or "-dcopy-" in window["id"]


def others():
    """Windows of every other packet, except automatic copy entries."""
    return sorted((w["start"], w["end"]) for w in load_registry(ROOT)["windows"]
                  if w["target"] == "node115" and not w["source"]["path"].startswith(REL + "/") and not is_copy(w))


def drop_copies(records):
    """Remove automatic copy entries whose extent equals a record; return those entries by start."""
    extents = sorted((r["start"], r["end"]) for r in records)
    components = {}
    for shard in sorted((ROOT / "research/byte-windows").glob("*.json")):
        document = json.loads(shard.read_text(encoding="utf-8"))
        windows = document.get("windows", [])
        kept = []
        for w in windows:
            copy = w.get("target") == "node115" and is_copy(w)
            if copy and (w["start"], w["end"]) in extents:
                components[w["start"]] = w
                continue
            require(not (copy and covered(extents, w["start"], w["end"])), "partial overlap with " + w["id"])
            kept.append(w)
        if len(kept) != len(windows):
            document["windows"] = kept
            shard.write_text(json.dumps(document, separators=(",", ":")) + chr(10), encoding="utf-8")
    return components


def search(image, functions, taken):
    by_size = collections.defaultdict(list)
    for start, end in image.ends.items():
        if not covered(taken, start, end):
            by_size[end - start].append(start)
    hits = {}
    for name, body, fields in functions:
        if owner(name) and all(f["kind"] in (2, 4, 9) and f["addend"] == -4 for f, _ in fields):
            for start in by_size[len(body)]:
                if start not in hits and agrees(image, start, body, fields):
                    hits[start] = name, body, fields
    return hits


def named(names, symbol):
    """Symbol without its hash, numbered when one function refers to several instances of that name."""
    group = names.setdefault(R.short(symbol), [])
    if symbol not in group:
        group.append(symbol)
    return R.short(symbol) + "#" + str(group.index(symbol))


def store(image, hits, sizes):
    records, data, offsets = [], b"", {}
    for start, (name, body, fields) in sorted(hits.items()):
        if body not in offsets:
            offsets[body] = len(data)
            data += body
        calls = [(sizes.get(w[1]), image.operand(start, f["offset"])) for f, w in fields
                 if w[0] == "symbol" and f["kind"] == R.PLT32]
        same = sum(size is not None and image.ends.get(at, at) - at == size for size, at in calls)
        names = {}
        records.append(dict(start=start, end=start + len(body), symbol=R.short(name), crate=owner(name),
                            source_offset=offsets[body], source_body_sha256=digest(body),
                            target_body_sha256=digest(image.body(start)),
                            direct_calls=len(calls), direct_calls_same_callee_size=same,
                            relocations=[f for f, _ in fields],
                            refers=[[w[0], named(names, w[1]) if w[0] == "symbol" else w[1]] for _, w in fields]))
    return records, data


def replay(image, records, data):
    total = collections.Counter()
    for r in records:
        start, size = r["start"], r["end"] - r["start"]
        body, target = data[r["source_offset"]:r["source_offset"] + size], image.body(start)
        require(digest(body) == r["source_body_sha256"] and digest(target) == r["target_body_sha256"], "digest")
        require(compare(body, target, r["relocations"])["relocation_qualified"], f"{start:#x} differs")
        require(agrees(image, start, body, list(zip(r["relocations"], r["refers"]))), f"{start:#x} operands")
        total.update(functions=1, bytes=size, raw_equal=sum(a == b for a, b in zip(body, target)),
                     direct_calls=r["direct_calls"],
                     direct_calls_same_callee_size=r["direct_calls_same_callee_size"])
    total["distinct_bodies"] = len({r["source_offset"] for r in records})
    return dict(total)


def controls(image, records, data):
    """Each must be rejected: a flipped byte outside relocations, a shifted start, a dropped relocation."""
    rejected, tried = collections.Counter(), collections.Counter()

    def check(kind, start, body, fields):
        tried[kind] += 1
        rejected[kind] += not agrees(image, start, body, fields)

    for r in records:
        size = r["end"] - r["start"]
        body, fields = data[r["source_offset"]:r["source_offset"] + size], list(zip(r["relocations"], r["refers"]))
        masked = {f["offset"] + i for f, _ in fields for i in range(4)}
        free = [i for i in range(size) if i not in masked]
        for at in (free[0], free[len(free) // 2], free[-1]):
            bad = bytearray(body)
            bad[at] ^= 1
            check("flipped_byte", r["start"], bytes(bad), fields)
        check("shifted_start", r["start"] + 1, body, fields)
        target = image.body(r["start"])
        drop = next((i for i, (f, _) in enumerate(fields)
                     if target[f["offset"]:f["offset"] + 4] != body[f["offset"]:f["offset"] + 4]), None)
        if drop is not None:
            check("dropped_relocation", r["start"], body, fields[:drop] + fields[drop + 1:])
    require(rejected == tried, "a control was accepted")
    return dict(rejected)


def register(records):
    sys.path.insert(0, str(ROOT / "tools"))
    import vaults_registry_i3925 as registry
    taken, seen, rows = others(), set(), []
    components = drop_copies(records)
    for w in load_registry(ROOT)["windows"]:  # copy entries replaced by an earlier run stay archived
        if w["id"].startswith(PREFIX) and "prior_candidate" in w and w["start"] not in components:
            components[w["start"]] = w["prior_candidate"]
    for i, r in enumerate(records):
        reuse = r["source_offset"] in seen
        seen.add(r["source_offset"])
        if covered(taken, r["start"], r["end"]):
            continue
        rows.append(dict(
            id=PREFIX + format(r["start"], "x"),
            label=r["crate"] + " generic instantiated for the Action / VoteGlobalAction MessagePack writers (" + r["symbol"] + ")",
            component=components[r["start"]]["component"] if r["start"] in components else "foundation",
            dependency="vendored-crates", dependency_identity="vendored-crates:" + r["crate"],
            target="node115", start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=REL + "/bodies.bin", encoding="binary", offset=r["source_offset"],
                        body_sha256=r["source_body_sha256"]),
            source_kind="published-crate rebuild"
            + (" (reused for an additional target copy of the same compiled body)" if reuse else ""),
            boundary_basis="Complete #115 .text FDE; every byte outside compiler relocations agrees; types are the "
                           "repository's Action reconstruction, so equal code shows equal layout, not nominal type identity",
            evidence=REL + "/records.json",
            relocations=dict(path=REL + "/records.json", pointer=["records", i, "relocations"])))
        if r["start"] in components:
            prior = components[r["start"]]
            rows[-1]["prior_candidate"] = prior  # the complete automatic copy entry, archived
    pins = {f"{REL}/{n}": digest((HERE / n).read_bytes()) for n in ("records.json", "bodies.bin")}
    shard = ROOT / SHARD
    document = json.loads(shard.read_text(encoding="utf-8"))
    keep = {row["id"] for row in rows}
    document["windows"] = [w for w in document["windows"] if not w["id"].startswith(PREFIX) or w["id"] in keep]
    shard.write_text(json.dumps(document, separators=(",", ":")) + chr(10), encoding="utf-8")
    replaced, added = registry.upsert_windows(rows, shard=SHARD, evidence=pins)
    print("registered:", len(rows), "windows,", sum(w["end"] - w["start"] for w in rows), "bytes;",
          len(records) - len(rows), "records already registered by other packets;",
          len(components), "automatic copy entries replaced (",
          sum(r["end"] - r["start"] for r in records if r["start"] in components), "bytes )")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, metavar="DIR")
    parser.add_argument("--control", choices=sorted(CONTROLS))
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image = R.Image(R.NODE.read_bytes())
    if args.build:
        functions = build(args.build, args.control)
        records, data = store(image, search(image, functions, others()), {n: len(b) for n, b, _ in functions})
        print("built", len(functions), "functions;", len(records), "target functions agree")
        if args.control:
            old = json.loads((HERE / "records.json").read_text(encoding="utf-8"))["records"]
            new = {r["start"] for r in records}
            left = collections.Counter((r["end"] - r["start"]) for r in old if r["start"] in new)
            print("control", args.control, "reproduces", sum(left.values()), "of", len(old), "stored records")
            print("not reproduced:", " ".join(f"{r['start']:#x}/{r['end'] - r['start']}" for r in old if r["start"] not in new))
            return
        if args.write:
            (HERE / "bodies.bin").write_bytes(data)
            (HERE / "records.json").write_text(
                json.dumps(dict(target_sha256=R.SHA, records=records), separators=(",", ":")) + chr(10), encoding="utf-8")
        else:
            old = {r["start"] for r in json.loads((HERE / "records.json").read_text(encoding="utf-8"))["records"]}
            new = {r["start"] for r in records}
            print("stored records reproduced by this build:", len(old & new), "of", len(old))
            require(old <= new, "a stored record is not reproduced")
    records, data = json.loads((HERE / "records.json").read_text(encoding="utf-8"))["records"], (HERE / "bodies.bin").read_bytes()
    print("replay", json.dumps(replay(image, records, data), sort_keys=True))
    print("controls rejected", json.dumps(controls(image, records, data), sort_keys=True))
    if args.register:
        register(records)


if __name__ == "__main__":
    main()
