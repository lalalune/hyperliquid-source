"""Place Rust switch cells using compiled function offsets and checked xrefs."""
import argparse
from collections import Counter, defaultdict
import json
import lzma
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LEADS = HERE.with_name("RE-002-node115-data-objects")
sys.path[:0] = [str(LEADS), str(ROOT / "tools")]
import objects
import scan
import byte_progress as bp
from byte_progress import digest, require
from fde_extents import fde_extents

SHARD = "research/data-windows/dep-vendored-crates-rust-switch.json"
INDEX = "research/data-windows.json"
REPORT = (HERE / "records.json").relative_to(ROOT).as_posix()
SOURCE = (HERE / "linked.bin").relative_to(ROOT).as_posix()
BUILDS = {0: "RE-010-alt-action-deserializers", 2: "RE-011-alt-evm-decoders",
          3: "RE-008-alt-exchange-book-records"}
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def candidates(node):
    # Prior ranges only supply the search list. Check each VA from the code.
    frames = {r["start"]: r["end"] for r in fde_extents(node.data)[1] if r["section"] == ".text"}
    registry = {r["start"]: r for r in bp.load_registry(ROOT, "research/byte-windows.json")["windows"]}
    wanted = defaultdict(list)
    with lzma.open(LEADS / "equal-ranges.tsv.xz", "rt") as stream:
        for line in stream:
            addr, size, build, func = line.split()
            a, n, k, f = int(addr, 16), int(size), int(build), int(func, 16)
            r = registry.get(f)
            if (not r or k not in BUILDS or n < 128 or node.section(a) != ".rodata"
                    or ("dependency" in r and (r["component"] != "foundation"
                                               or r["dependency"] != "vendored-crates"))
                    or r.get("comparison_mode") == "extent-mismatch"):
                continue
            length = r["end"] - f
            require(r["target"] == "node115" and frames[f] == r["end"]
                    and digest(node.read(f, length)) == r["target_body_sha256"], "consumer")
            wanted[k, length, n].append((f, a, r["component"], r.get("dependency")))
    return wanted


def place(obj, sec, ro, fields, f, node):
    """Return the input section at its sole xref-derived base, or reject this pair."""
    text = obj.body(sec)
    target = node.read(f, len(text))
    refs = []
    end = 0
    for off, kind, sym, add in fields:
        if kind not in (2, 4, 9, 41, 42) or off < end or off + 4 > len(text):
            return
        if text[end:off] != target[end:off] or any(text[off:off+4]):
            return
        end = off + 4
        s = obj.syms[sym]
        if s[3] == ro:
            if kind != 2:
                return
            # R_X86_64_PC32 = S + A - P. Decode only the consumer's operand.
            start = f + off + struct.unpack_from("<i", target, off)[0] - s[4] - add
            refs.append((off, start, s[4] + add + 4))
    if not refs or text[end:] != target[end:]:
        return
    base = refs[0][1]
    size = obj.secs[ro][4]
    if (base % obj.secs[ro][6] or node.section(base) != ".rodata"
            or node.section(base+size-1) != ".rodata" or any(obj.body(ro))):
        return
    starts = {addr: (n, op) for addr, n, op, _ in CS.disasm_lite(target, f)}
    if sum(n for n, _ in starts.values()) != len(target):
        return
    sites = []
    for off, start, b in refs:
        if (start != base or b % 4 or not 0 <= b < size
                or starts.get(f+off-3) != (7, "lea") or target[off-2] != 0x8d
                or target[off-1] & 0xc7 != 5):
            return
        sites.append([off-3, b, target[off-3:off+4].hex()])
    bases = {b for _, _, b in refs}
    if 0 not in bases:
        return
    body = bytearray(obj.body(ro))
    sub = wrong = 0
    cells = obj.rela(ro)
    if len(cells)*4 != size:
        return
    for i, (off, kind, sym, add) in enumerate(cells):
        s = obj.syms[sym]
        if off != i*4 or kind != 2 or s[3] != sec:
            return
        if off in bases:
            sub = off
        delta = f + s[4] + add - (base + off)
        if base + sub + delta not in starts:
            return
        wrong += sub != 0
        struct.pack_into("<i", body, off, delta)
    return base, bytes(body), sites, wrong


def compare(out):
    node = scan.Node()
    wanted = candidates(node)
    results = {}
    for k, harness in BUILDS.items():
        folder = out / f"b{k}/x86_64-unknown-linux-gnu/release/deps"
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
                    if n < 128 or not obj.rela(ro):
                        continue
                    for f, a, owner, dep in wanted.get((k, length, n), ()):
                        if a in results:
                            continue
                        result = place(obj, sec, ro, fields, f, node)
                        if not result:
                            continue
                        base, body, refs, wrong = result
                        if base != a or body != node.read(a, n):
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
                        results[a] = record, body
        print(k, harness, "cumulative sections", len(results), "bytes",
              sum(len(b) for _, b in results.values()), flush=True)
    print("Candidate sections and bytes", sum(map(len, wanted.values())),
          sum(n * len(v) for (_, _, n), v in wanted.items()), flush=True)
    require(len(results) == sum(map(len, wanted.values())) == 3532 and
            sum(len(b) for _, b in results.values()) == 2600564, "incomplete population")
    return results


def register(results, write):
    require(all(any(r["build"] == k for r, _ in results.values()) for k in BUILDS), "missing build")
    rows, records, data = [], [], bytearray()
    for a, (r, body) in sorted(results.items()):
        records.append(r)
        n = len(body)
        h = digest(body)
        rows.append(dict(id=f"node115-rust-switch-{a:x}", target="node115", component=r["component"],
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
    print("node #115", scan.SHA256, flush=True)
    print(stats, digest(data), flush=True)
    report = (json.dumps(dict(target_sha256=scan.SHA256, builds=BUILDS, metrics=stats,
                              sections=records), indent=1)+"\n").encode()
    index = json.loads((ROOT / INDEX).read_bytes(), object_pairs_hook=bp.unique_object)
    require(index["targets"]["node115"]["sha256"] == scan.SHA256, "target")
    shards = {}
    for row in rows:
        path = SHARD if "dependency" in row else (
            "research/data-windows/fp-" + row["component"] + "-rust-switch.json")
        shard = shards.setdefault(path, dict(schema_version=1, windows=[], data_windows=[]))
        shard["data_windows"].append(row)
    if write:
        (ROOT / SOURCE).write_bytes(data)
        (ROOT / REPORT).write_bytes(report)
        index["evidence_sha256"].update({SOURCE:digest(data), REPORT:digest(report)})
        for path, shard in sorted(shards.items()):
            (ROOT / path).write_text(json.dumps(shard, separators=(",", ":"))+"\n")
            if path not in index.setdefault("shards", []):
                index["shards"].append(path)
        (ROOT / INDEX).write_text(json.dumps(index, indent=2)+"\n")
    require((ROOT / SOURCE).read_bytes() == data and (ROOT / REPORT).read_bytes() == report
            and all(bp.load_registry(ROOT, path) == shard and path in index["shards"]
                    for path, shard in shards.items()), "replay")
    components = json.loads((ROOT / "research/components.json").read_bytes())["components"]
    covered = bp.load_coverage(ROOT, INDEX, components)["data_windows"]
    checked = [r for r in covered if r["evidence"] == REPORT]
    require(len(checked) == len(rows) and all(r["raw_equal"] and not r["relocation_bytes"]
            for r in checked), "catalogue comparison")
    print("All linked bytes equal without masks. Both shifts and three bit flips per section rejected.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    register(compare(args.out), args.register)
