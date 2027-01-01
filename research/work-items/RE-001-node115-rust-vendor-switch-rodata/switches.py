"""Verify full jump-table inputs of six Rust harnesses with their registered consumers."""
import argparse
from collections import Counter, defaultdict
import json
import lzma
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LEADS = HERE.with_name("RE-002-node115-data-objects")
sys.path[:0] = [str(LEADS), str(ROOT/"tools"),
                str(HERE.with_name("RE-001-node115-rust-switch-rodata"))]
import objects
from replay import place
import scan
import byte_progress as bp
from byte_progress import digest, require
from fde_extents import fde_extents

INDEX = "research/data-windows.json"
REPORT = (HERE/"records.json").relative_to(ROOT).as_posix()
SOURCE = (HERE/"linked.bin").relative_to(ROOT).as_posix()
BUILDS = {
    21: "RE-002-node115-deps-wave-requests",
    19: "RE-002-node115-deps-wave-content",
    20: "RE-002-node115-deps-wave-operations",
    10: "RE-002-i3929-h2-tracing-log-census/harness",
    18: "RE-015-node115-constants-cgu-order/harness",
    26: "RE-002-node115-rmp-serde-any-num-census/harness",
}


def candidates(node, discover):
    allowed = None if discover else {int(r["va"],16) for r in
                                     json.loads((ROOT/REPORT).read_bytes())["sections"]}
    windows = {r["start"]:r for r in bp.load_registry(ROOT,"research/byte-windows.json")["windows"]
               if r["target"] == "node115" and r.get("comparison_mode") != "extent-mismatch"}
    frames = {(r["start"],r["end"]) for r in fde_extents(node.data)[1]}
    taken = {r["address"] for r in bp.load_registry(ROOT,INDEX)["data_windows"]
             if r["target"] == "node115" and r["evidence"] != REPORT}
    wanted = defaultdict(list)
    with lzma.open(LEADS/"equal-ranges.tsv.xz", "rt") as lines:
        for line in lines:
            a, n, k, f = line.split()
            a, n, k, f = int(a,16), int(n), int(k), int(f,16)
            if a in taken or k not in BUILDS or f not in windows or node.section(a) != ".rodata":
                continue
            if allowed is not None and a not in allowed:
                continue
            reg = windows[f]
            length = reg["end"] - f
            if (f, f+length) not in frames:
                continue
            require(digest(node.read(f, length)) == reg["target_body_sha256"], "consumer")
            wanted[k,length,n].append((a, f, reg["component"], reg.get("dependency")))
    return wanted


def independent(f, n, a, data, sites):
    lines = subprocess.check_output(["objdump", "-dw", f"--start-address={f:#x}",
               f"--stop-address={f+n:#x}", ROOT/"artifacts/node/115/hl-node"], text=True)
    insns = {int(line.split(":")[0],16):line for line in lines.splitlines() if ":\t" in line}
    bases = set()
    for offset, sub, raw in sites:
        line = insns[f+offset]
        require(raw in line.replace(" ", "") and f"# {a+sub:x} " in line, "GNU LEA")
        bases.add(sub)
    invalid = 0
    for off in range(0,len(data),4):
        if off in bases:
            base = a+off
        delta, = struct.unpack_from("<i", data, off)
        require(base+delta in insns, "GNU instruction start")
        invalid += a+delta not in insns
    return invalid


def compare(out, discover):
    node = scan.Node()
    wanted = candidates(node, discover)
    results = {}
    for k, harness in BUILDS.items():
        files = sorted((out/f"b{k}/x86_64-unknown-linux-gnu/release/deps").glob("*.o"))
        require(files, "missing build "+harness)
        for obj in objects.load(files):
            for _, (name, _, _, sec, value, length) in obj.funcs:
                if value or length != obj.secs[sec][4]:
                    continue
                fields = obj.rela(sec)
                for ro in sorted({obj.syms[r[2]][3] for r in fields if r[1] == 2}):
                    if not 0 < ro < len(obj.secs) or not obj.secs[ro][0].startswith(".rodata."):
                        continue
                    n = obj.secs[ro][4]
                    if not obj.rela(ro):
                        continue
                    for a, f, owner, dep in wanted.get((k,length,n), ()):
                        if a in results:
                            continue
                        result = place(obj,sec,ro,fields,f,node)
                        if not result or result[0] != a or result[1] != node.read(a,n):
                            continue
                        _, body, sites, changed = result
                        invalid = independent(f, length, a, body, sites)
                        require(body != node.read(a-4,n) and body != node.read(a+4,n), "shift control")
                        for off in (0, n//2, n-1):
                            mutated = bytearray(body)
                            mutated[off] ^= 1
                            require(bp.compare_data(mutated,body,[],{},a)["raw_difference_offsets"] == [off],
                                    "bit control")
                        entry = dict(va=hex(a), size=n, build=k, consumer=hex(f), length=length,
                                     component=owner, dependency=dep, symbol=name,
                                     input_sha256=digest(obj.body(sec)), refs=sites,
                                     secondary_cells=changed, invalid_single_base=invalid)
                        results[a] = entry, body
        group = [r for r,b in results.values() if r["build"] == k]
        print(k, harness, len(group), sum(r["size"] for r in group), flush=True)
    # Same unlinked consumer digest, independently placed local switch deltas.
    anchor, first = results[0x53f15c]
    for a in (0x695eb4, 0x80f614):
        r, body = results[a]
        require(r["input_sha256"] == anchor["input_sha256"] and len(first) == len(body) == 972
                and all(first[i:i+4] != body[i:i+4] for i in range(0,972,4)), "sibling control")
    return results


def register(results, write):
    require(all(any(r["build"] == k for r, _ in results.values()) for k in BUILDS), "missing build")
    rows, records, data = [], [], bytearray()
    for a, (r, body) in sorted(results.items()):
        records.append(r)
        n = len(body)
        h = digest(body)
        rows.append(dict(id=f"node115-rust-wave-{a:x}", target="node115", component=r["component"],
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
    stats.update(invalid_single_base=sum(r["invalid_single_base"] for r in records),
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
        path = f"research/data-windows/{owner}-rust-wave.json"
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
                        help="search all eligible equal-range leads")
    args = parser.parse_args()
    register(compare(args.out, args.discover), args.register)
