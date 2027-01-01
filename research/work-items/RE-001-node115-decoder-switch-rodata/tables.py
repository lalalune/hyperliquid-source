"""Place post-ThinLTO switch inputs referenced by complete node #115 decoder windows."""
import argparse
from collections import Counter, defaultdict
import json
import re
import struct
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.with_name("RE-001-node115-rust-dispatch-rodata")))
from dispatch import INDEX, bp, digest, fde_extents, objects, place, require, scan
import objdump_check

REPORT = (HERE / "records.json").relative_to(ROOT).as_posix()
SOURCE = (HERE / "linked.bin").relative_to(ROOT).as_posix()
BUILDS = ["rmp", "json", "second", "pair", "state", "evm", "state-json", "orders", "rows"]


def consumers(node, discover, taken):
    allowed = None if discover else {int(r["consumer"], 16)
                                     for r in json.loads((ROOT / REPORT).read_bytes())["sections"]}
    frames = {(r["start"], r["end"]) for r in fde_extents(node.data)[1] if r["section"] == ".text"}
    wanted = defaultdict(list)
    for r in bp.load_registry(ROOT, "research/byte-windows.json")["windows"]:
        f, end = r["start"], r["end"]
        if (r["target"] != "node115" or (f, end) not in frames or
                r.get("comparison_mode") == "extent-mismatch" or
                (allowed is not None and f not in allowed)):
            continue
        raw = node.read(f, end-f)
        # Require a potential uncovered subtable before doing a full decode.
        for match in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", raw):
            off = match.end()
            if off + 4 > len(raw):
                continue
            addr = f + off + 4 + struct.unpack_from("<i", raw, off)[0]
            if addr % 4 or node.section(addr) != ".rodata" or taken[addr]:
                continue
            if not f <= addr + struct.unpack("<i", node.read(addr, 4))[0] < end:
                continue
            require(digest(raw) == r["target_body_sha256"], "consumer digest")
            wanted[len(raw), raw[0]].append((f, r["component"], r.get("dependency")))
            break
    return wanted


def compare(out, discover):
    node = scan.Node()
    taken = bytearray(len(node.data))
    for r in bp.load_registry(ROOT, INDEX)["data_windows"]:
        if r["target"] == "node115" and r["section"] == ".rodata" and r["evidence"] != REPORT:
            a = r["address"]
            taken[a:a+r["size"]] = b"\1" * r["size"]
    wanted = consumers(node, discover, taken)
    results = {}
    paired = set()
    for k in BUILDS:
        files = sorted((out / k / "x86_64-unknown-linux-gnu/release/deps").glob("*.rcgu.o.rcgu.o"))
        require(bool(files), "missing objects for " + k)
        for obj in objects.load(files):
            for _, (name, _, _, sec, value, length) in obj.funcs:
                if value or length != obj.secs[sec][4]:
                    continue
                fields = obj.rela(sec)
                for ro in sorted({obj.syms[s][3] for _, kind, s, _ in fields if kind == 2}):
                    if not 0 < ro < len(obj.secs):
                        continue
                    section, typ, flags, _, n, _, _ = obj.secs[ro]
                    if (not section.startswith(".rodata.") or typ != 1 or flags != objects.ALLOC
                            or not obj.rela(ro)):
                        continue
                    code = obj.body(sec)
                    for f, owner, dep in wanted.get((length, code[0]), ()):
                        if f in paired:
                            continue
                        result = place(obj, sec, ro, fields, f, node)
                        if not result:
                            continue
                        a, body, refs, wrong = result
                        if any(taken[a:a+n]) or node.read(a, n) != body:
                            continue
                        require(body not in (node.read(a-4, n), node.read(a+4, n)), "shift")
                        for pos in (0, n//2, n-1):
                            bad = bytearray(body)
                            bad[pos] ^= 1
                            require(bp.compare_data(bad, body, [], {}, a)["raw_difference_offsets"]
                                    == [pos], "mutation")
                        record = dict(va=hex(a), size=n, build=k, consumer=hex(f), length=length,
                                      component=owner, dependency=dep, symbol=name,
                                      input_sha256=digest(code), refs=refs, secondary_cells=wrong)
                        results[a] = record, body
                        taken[a:a+n] = b"\1" * n
                        paired.add(f)
        group = [r for r, _ in results.values() if r["build"] == k]
        print(k, len(group), sum(r["size"] for r in group), flush=True)
    return results


def twins(results):
    for a, b, c in ((0x4e9518, 0x74167c, 0x873bd0),
                    (0x5a9180, 0x716ca8, 0x8a2e0c),
                    (0x5deaac, 0x7a58f8, 0x92dfcc),
                    (0x4d44a4, 0x741ea4, 0x8dbb90),
                    (0x5b1294, 0x713774, 0x8e4cac)):
        first, body = results[a]
        for dst in (b, c):
            r, other = results[dst]
            shift = int(r["consumer"], 16) - int(first["consumer"], 16) - (dst - a)
            require(shift and first["input_sha256"] == r["input_sha256"]
                    and len(body) == len(other), "sibling shape")
            for off in range(0, len(body), 4):
                x = struct.unpack_from("<i", body, off)[0]
                y = struct.unpack_from("<i", other, off)[0]
                require(y - x == shift, "wrong sibling placement")
        print(hex(a), hex(b), hex(c), len(body)//4, "cells differ at each sibling")


def register(results, write, *, family="decoder-switch"):
    require(all(any(r["build"] == k for r, _ in results.values()) for k in BUILDS), "missing build")
    rows, records, data = [], [], bytearray()
    for a, (r, body) in sorted(results.items()):
        records.append(r)
        n = len(body)
        h = digest(body)
        rows.append(dict(id=f"node115-{family}-{a:x}", target="node115", component=r["component"],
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
    stats.update(small=sum(r["size"] < 128 for r in records),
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
        path = f"research/data-windows/{owner}-{family}.json"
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
    results = compare(args.out, args.discover)
    twins(results)
    register(results, args.register)
    objdump_check.HERE = HERE
    objdump_check.main()
