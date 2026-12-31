"""Place Rust switch cells using compiled function offsets and checked xrefs."""
import argparse
from collections import Counter, defaultdict
import json
import lzma
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LEADS = HERE.with_name("RE-002-node115-data-objects")
sys.path[:0] = [str(LEADS), str(ROOT / "tools")]
sys.path.insert(0, str(HERE.with_name("RE-001-node115-rust-switch-rodata")))
from replay import place
import objects
import scan
import byte_progress as bp
from byte_progress import digest, require
from fde_extents import fde_extents

INDEX = "research/data-windows.json"
REPORT = (HERE / "records.json").relative_to(ROOT).as_posix()
SOURCE = (HERE / "linked.bin").relative_to(ROOT).as_posix()
BUILDS = {
    0: "RE-010-alt-action-deserializers/harness",
    2: "RE-011-alt-evm-decoders/harness",
    3: "RE-008-alt-exchange-book-records/harness",
    4: "RE-008-alt-oracle-hip3-template/harness",
    5: "RE-008-alt-spot-evm-outcome/harness",
    25: "RE-002-node115-elf-rmp-message-readers",
    24: "RE-002-node115-elf-rmp-action-readers",
    23: "RE-002-node115-elf-json-small-map",
    22: "RE-007-node115-dex-registry-identity-batch-9/harness",
    1: "RE-010-alt-action-serializers/harness",
    8: "RE-010-alt-trading-state-json-decoders/harness",
}


def candidates(node, discover):
    # Replay only the original consumers when later code windows have landed.
    selected = None if discover else {int(r["consumer"], 16) for r in
                                      json.loads((ROOT / REPORT).read_bytes())["sections"]}
    frames = {r["start"]: r["end"] for r in fde_extents(node.data)[1] if r["section"] == ".text"}
    prior = HERE.with_name("RE-001-node115-rust-switch-rodata") / "records.json"
    covered = {int(r["consumer"], 16) for r in json.loads(prior.read_bytes())["sections"]}
    wanted = defaultdict(list)
    for r in bp.load_registry(ROOT, "research/byte-windows.json")["windows"]:
        f = r["start"]
        if (r["target"] != "node115" or f in covered or r.get("dependency") == "native-libraries"
                or r.get("comparison_mode") == "extent-mismatch" or frames.get(f) != r["end"]):
            continue
        if selected is not None and f not in selected:
            continue
        length = r["end"] - f
        body = node.read(f, length)
        if b"\x8d" not in body:
            continue
        require(digest(body) == r["target_body_sha256"], "consumer")
        wanted[length, body[0]].append((f, r["component"], r.get("dependency")))
    return wanted


def compare(out, discover):
    node = scan.Node()
    wanted = candidates(node, discover)
    results = {}
    paired = set()
    for k, harness in BUILDS.items():
        build = "b5-linked" if k == 5 else f"b{k}"
        folder = out / build / "x86_64-unknown-linux-gnu/release/deps"
        paths = sorted(folder.glob("*.o"))
        require(paths, "build required: " + harness)
        for obj in objects.load(paths):
            for _, symbol in obj.funcs:
                name, _, _, sec, value, length = symbol
                if value or length != obj.secs[sec][4]:
                    continue
                fields = obj.rela(sec)
                sections = {obj.syms[r[2]][3] for r in fields if r[1] == 2}
                for ro in sorted(sections):
                    if not 0 < ro < len(obj.secs) or not obj.secs[ro][0].startswith(".rodata."):
                        continue
                    n = obj.secs[ro][4]
                    if not obj.rela(ro):
                        continue
                    for f, owner, dep in wanted.get((length, obj.body(sec)[0]), ()):
                        if f in paired:
                            continue
                        result = place(obj, sec, ro, fields, f, node)
                        if not result:
                            continue
                        a, body, refs, wrong = result
                        if body != node.read(a, n):
                            continue
                        for shift in (-4, 4):
                            require(node.read(a+shift, n) != body, "shift control")
                        for pos in [0, n//2, n-1]:
                            corrupt = bytearray(body)
                            corrupt[pos] ^= 1
                            require(bp.compare_data(corrupt, node.read(a, n), [], {}, a)
                                    ["raw_difference_offsets"] == [pos], "one-bit control")
                        record = dict(va=hex(a), size=n, build=k, consumer=hex(f), length=length,
                                      component=owner, dependency=dep,
                                      symbol=name, input_sha256=digest(obj.body(sec)), refs=refs,
                                      secondary_cells=wrong)
                        require(a not in results, "overlap")
                        results[a] = record, body
                        paired.add(f)
        print(k, harness, "cumulative sections", len(results), "bytes",
              sum(len(b) for _, b in results.values()), flush=True)
    # Repeated unlinked bodies need independent PC-relative placements.
    anchor, body = results[0x50bc80]
    require(len(body) == 1888, "any_inner section length")
    for clone in (0x6cba40, 0x8380c0):
        r, other = results[clone]
        require(r["input_sha256"] == anchor["input_sha256"] and r["refs"] != anchor["refs"],
                "same source shape with distinct xrefs")
        require(all(x != y for x, y in zip(body, other, strict=True)), "wrong placement control")
    print("0x50bc80 at either sibling VA fails at all 472 cells, 1888 bytes each")
    return results


def register(results, write):
    require(all(any(r["build"] == k for r, _ in results.values()) for k in BUILDS), "missing build")
    rows, records, data = [], [], bytearray()
    for a, (r, body) in sorted(results.items()):
        records.append(r)
        n = len(body)
        h = digest(body)
        rows.append(dict(id=f"node115-rust-dispatch-{a:x}", target="node115", component=r["component"],
                         label="Rust switch for " + r["consumer"],
                         section=".rodata", address=a, size=n, target_body_sha256=h,
                         source=dict(path=SOURCE, encoding="binary", offset=len(data), length=n,
                                     body_sha256=h),
                         source_kind="rustc 1.95.0 PC32 cells at #115 VAs",
                         boundary_basis="Complete relocatable input section, all local cases decoded",
                         evidence=REPORT, relocations=None))
        if r["dependency"]:
            rows[-1]["dependency"] = r["dependency"]
        data.extend(body)
    counts = Counter(r["consumer"] for r in records)
    stats = dict(bytes=len(data), sections=len(rows), consumers=len(counts), cells=len(data)//4,
                 references=sum(len(r["refs"]) for r in records),
                 bases=sum(len({s[1] for s in r["refs"]}) for r in records),
                 wrong_with_first_base=sum(r["secondary_cells"] for r in records))
    with lzma.open(LEADS / "equal-ranges.tsv.xz", "rt") as stream:
        leads = {int(line.split()[0], 16) for line in stream}
    extra = [len(body) for a, (_, body) in results.items() if a not in leads]
    stats.update(starts_outside_prior_list=len(extra), bytes_outside_prior_list=sum(extra),
                 small=sum(r["size"] < 128 for r in records),
                 distinct_code_hashes=len({r["input_sha256"] for r in records}),
                 multiple_bases=sum(r["secondary_cells"] > 0 for r in records))
    print("node #115", scan.SHA256)
    print(stats, digest(data))
    report = (json.dumps(dict(target_sha256=scan.SHA256, builds=BUILDS, metrics=stats,
                              sections=records), indent=1, sort_keys=True)+"\n").encode()
    index = json.loads((ROOT / INDEX).read_bytes(), object_pairs_hook=bp.unique_object)
    require(index["targets"]["node115"]["sha256"] == scan.SHA256, "target")
    shards = {}
    for row in rows:
        owner = "fp-" + row["component"]
        if "dependency" in row:
            owner = "dep-" + row["dependency"] + "-" + row["component"]
        path = f"research/data-windows/{owner}-rust-dispatch.json"
        shard = shards.setdefault(path, dict(schema_version=1, windows=[], data_windows=[]))
        shard["data_windows"].append(row)
    if write:
        (ROOT / SOURCE).write_bytes(data)
        (ROOT / REPORT).write_bytes(report)
        index["evidence_sha256"].update({SOURCE:digest(data), REPORT:digest(report)})
        for path, shard in sorted(shards.items()):
            (ROOT / path).write_text(json.dumps(shard, separators=(",", ":"), sort_keys=True)+"\n")
            if path not in index.setdefault("shards", []):
                index["shards"].append(path)
        (ROOT / INDEX).write_text(json.dumps(index, indent=2, sort_keys=True)+"\n")
    require((ROOT / SOURCE).read_bytes() == data and (ROOT / REPORT).read_bytes() == report
            and all(bp.load_registry(ROOT, path) == shard and path in index["shards"]
                    for path, shard in shards.items()), "replay")
    components = json.loads((ROOT / "research/components.json").read_bytes())["components"]
    covered = bp.load_coverage(ROOT, INDEX, components)["data_windows"]
    checked = [r for r in covered if r["evidence"] == REPORT]
    require(len(checked) == len(rows) and all(r["raw_equal"] and not r["relocation_bytes"]
            for r in checked), "catalogue comparison")
    print("All linked bytes equal without masks. Both shifts and three bit flips per section rejected.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--discover", action="store_true",
                        help="search all currently registered eligible functions")
    args = parser.parse_args()
    register(compare(args.out, args.discover), args.register)
