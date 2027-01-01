"""Match the rmp-serde pair-sequence writers of the AgentTracker user_to_extra_agents and agent_to_user fields with #115.

Without arguments: replay bodies.bin and records.json against the target (no compiler needed).
--build DIR   compile harness/ into the new directory DIR and search every uncompared #115 function.
--write       with --build: store bodies.bin and records.json.
--control     with --build: no-hint = unmodified rmp-serde 1.3.0 (no inline hint on From<&Serializer>);
              no-sibling = drop the agent_to_user and address_to_nonce_set fields.
--register    add the windows nobody else has registered (idempotent).
Compared: code of published crates (rmp-serde, serde_core) instantiated for IndexMap<User, Vec<ExtraAgent>> and
IndexMap<User, User> written with indexmap::map::serde_seq through rmp_serde::to_vec_named (harness/l1/src/main.rs,
mod xt). The build copies harness/ and the vendored rmp-serde 1.3.0 below DIR and adds one inlining hint,
inline(always) on UnknownLengthCompound::from (HINT); no other dependency source changes.
"""
import argparse
import bisect
import collections
import importlib.util
import json
import os
from pathlib import Path
import shutil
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
RMPS = ROOT / "src/node-runtime/vendor/rmp-serde-1.3.0"
HINT = "    fn from(se: &Serializer<W, C>) -> Self {"
ATTR = "        " + chr(35) + '[serde(with = "indexmap::map::serde_seq")]' + chr(10)
SIBLINGS = [ATTR + "        pub agent_to_user: IndexMap<User, User>," + chr(10),
            ATTR + "        pub address_to_nonce_set: IndexMap<User, Vec<u64>>," + chr(10)]
CONTROLS = ("no-hint", "no-sibling")
OTHER = {  # further hits of the same build: what the function is, from its callers in #115
    0x41b0d00: "generic instantiated for chrono NaiveDateTime, called from the rmp-serde newtype serializer 0x419a5c0 "
               "(the ExtraAgent valid_until Time path, calls at 0x419a631 and 0x41a03f1)",
}
CALLERS = {  # target function -> (component of its caller, caller)
    0x415c1d0: ("abci", "ABCI checkpoint AgentTracker writer 0x3c13960 (call at 0x3c14ae0)"),
    0x22304b0: ("exchange", "exchange AgentTrackerRmp struct writer 0x2897160 (call at 0x289724b)"),
}


def owner(symbol):
    """Published crate that owns a compiled function, or None for harness and sysroot code."""
    inner = symbol.lstrip("_ZN0123456789").replace("$LT$", "").replace("$RF$mut$u20$", "").lstrip("_")
    for text, crate in (("rmp_serde..", "rmp-serde"), ("rmp_serde", "rmp-serde"), ("serde_core", "serde_core")):
        if inner.startswith(text):
            return crate
    return None


def prepare(directory, control):
    """Copy the harness and rmp-serde below DIR; repository-relative paths become absolute."""
    shutil.copytree(HERE / "harness", directory / "harness")
    shutil.copytree(RMPS, directory / "rmps")
    top = directory / "harness/Cargo.toml"
    text = top.read_text().replace('"../../../../src/node-runtime/vendor/rmp-serde-1.3.0"', '"' + str(directory / "rmps") + '"')
    top.write_text(text.replace('"../../../../src/', '"' + str(ROOT / "src") + "/"))
    l1 = directory / "harness/l1/Cargo.toml"
    l1.write_text(l1.read_text().replace('"../../../../../src/', '"' + str(ROOT / "src") + "/"))
    if control != "no-hint":
        enc = directory / "rmps/src/encode.rs"
        text = enc.read_text()
        require(text.count(HINT) == 1, "hint anchor moved")
        enc.write_text(text.replace(HINT, "    " + chr(35) + "[inline(always)]" + chr(10) + HINT))
    if control == "no-sibling":
        main = directory / "harness/l1/src/main.rs"
        text = main.read_text()
        for field in SIBLINGS:
            require(text.count(field) == 1, "sibling field moved")
            text = text.replace(field, "")
        main.write_text(text)


def build(directory, control=None):
    require(not directory.exists() or not any(directory.iterdir()), f"{directory} must be new or empty")
    directory.mkdir(parents=True, exist_ok=True)
    directory = directory.resolve()
    prepare(directory, control)
    env = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_TARGET_DIR=str(directory / "target"), CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "-p", "hl_agent_tracker_l1",
                    "--manifest-path", str(directory / "harness/Cargo.toml")], check=True, env=env)
    functions, shared = {}, {}
    for path in sorted((directory / "target").glob("release/deps/*.o")):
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
        document = json.loads(shard.read_text())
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
            shard.write_text(json.dumps(document, separators=(",", ":"), sort_keys=True) + chr(10))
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


def label(r):
    if r["start"] in CALLERS:
        return (r["crate"] + " generic instantiated for the AgentTracker user_to_extra_agents IndexMap pair sequence ("
                + r["symbol"] + "); caller: " + CALLERS[r["start"]][1])
    if r["start"] in OTHER:
        return r["crate"] + " " + OTHER[r["start"]] + " (" + r["symbol"] + ")"
    raise SystemExit(f"no label for {r['start']:#x}: inspect the hit before registering it")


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
            label=label(r),
            component=components[r["start"]]["component"] if r["start"] in components else CALLERS[r["start"]][0],
            dependency="vendored-crates", dependency_identity="vendored-crates:" + r["crate"],
            target="node115", start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=REL + "/bodies.bin", encoding="binary", offset=r["source_offset"],
                        body_sha256=r["source_body_sha256"]),
            source_kind="published-crate rebuild"
            + (" (reused for an additional target copy of the same compiled body)" if reuse else ""),
            boundary_basis="Complete #115 .text FDE; every byte outside compiler relocations agrees; built with one inlining "
                           "hint in a copy of rmp-serde 1.3.0 (UnknownLengthCompound::from); User and the sibling fields are "
                           "stand-ins, so equal code shows equal row layout, not nominal type identity",
            evidence=REL + "/records.json",
            relocations=dict(path=REL + "/records.json", pointer=["records", i, "relocations"])))
        if r["start"] in components:
            prior = components[r["start"]]
            rows[-1]["prior_candidate"] = prior  # the complete automatic copy entry, archived
    pins = {f"{REL}/{n}": digest((HERE / n).read_bytes()) for n in ("records.json", "bodies.bin")}
    shard = ROOT / SHARD
    document = json.loads(shard.read_text())
    keep = {row["id"] for row in rows}
    document["windows"] = [w for w in document["windows"] if not w["id"].startswith(PREFIX) or w["id"] in keep]
    shard.write_text(json.dumps(document, separators=(",", ":"), sort_keys=True) + chr(10))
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
            old = json.loads((HERE / "records.json").read_text())["records"]
            new = {r["start"] for r in records}
            left = collections.Counter((r["end"] - r["start"]) for r in old if r["start"] in new)
            print("control", args.control, "reproduces", sum(left.values()), "of", len(old), "stored records")
            print("not reproduced:", " ".join(f"{r['start']:#x}/{r['end'] - r['start']}" for r in old if r["start"] not in new))
            return
        if args.write:
            (HERE / "bodies.bin").write_bytes(data)
            (HERE / "records.json").write_text(
                json.dumps(dict(target_sha256=R.SHA, records=records), separators=(",", ":"), sort_keys=True) + chr(10))
        else:
            old = {r["start"] for r in json.loads((HERE / "records.json").read_text())["records"]}
            new = {r["start"] for r in records}
            print("stored records reproduced by this build:", len(old & new), "of", len(old))
            require(old <= new, "a stored record is not reproduced")
    records, data = json.loads((HERE / "records.json").read_text())["records"], (HERE / "bodies.bin").read_bytes()
    print("replay", json.dumps(replay(image, records, data), sort_keys=True))
    print("controls rejected", json.dumps(controls(image, records, data), sort_keys=True))
    if args.register:
        register(records)


if __name__ == "__main__":
    main()
