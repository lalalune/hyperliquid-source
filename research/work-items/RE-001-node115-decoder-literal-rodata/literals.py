"""Compare complete unmerged read-only objects via registered code and PC32."""
import argparse
import importlib.util
from collections import Counter, defaultdict
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.with_name("RE-001-node115-rust-dispatch-rodata")))
from dispatch import INDEX, bp, digest, fde_extents, objects, require, scan

spec = importlib.util.spec_from_file_location(
    "literal_inputs", HERE.with_name("RE-001-node115-rust-literal-rodata") / "replay.py")
literal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(literal)

BUILDS = ['rmp', 'json', 'second', 'pair', 'state', 'evm', 'state-json', 'orders', 'rows',
          'b21', 'b20', 'b10', 'b18']
REPORT = (HERE / "records.json").relative_to(ROOT).as_posix()
SOURCE = (HERE / "compiled.bin").relative_to(ROOT).as_posix()


def consumers(node, discover):
    selected = None if discover else {int(r["consumer"], 16) for r in
                                      json.loads((ROOT / REPORT).read_bytes())["sections"]}
    frames = {r["start"]: r["end"] for r in fde_extents(node.data)[1] if r["section"] == ".text"}
    wanted = defaultdict(list)
    for r in bp.load_registry(ROOT, "research/byte-windows.json")["windows"]:
        f = r["start"]
        if (r["target"] != "node115" or r.get("comparison_mode") == "extent-mismatch"
                or frames.get(f) != r["end"] or (selected is not None and f not in selected)):
            continue
        length = r["end"] - f
        body = node.read(f, length)
        require(digest(body) == r["target_body_sha256"], "FDE digest")
        wanted[length, body[0]].append((f, r["component"], r.get("dependency")))
    return wanted


def compare(out, discover):
    node = scan.Node()
    wanted = consumers(node, discover)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    prior = bp.load_registry(ROOT, INDEX)["data_windows"]
    taken = bytearray(len(node.data))
    for r in prior:
        if r["section"] == ".rodata" and r["evidence"] != REPORT:
            a = r["address"]
            taken[a:a+r["size"]] = bytes([1])*r["size"]
    results = {}
    for k in BUILDS:
        folder = out / k / "x86_64-unknown-linux-gnu/release/deps"
        paths = sorted(folder.glob("*.rcgu.o.rcgu.o"))
        require(bool(paths), k)
        for obj in objects.load(paths):
            for _, (symbol, _, _, sec, value, length) in obj.funcs:
                if value or length != obj.secs[sec][4]:
                    continue
                refs = literal.inputs(obj, sec)
                if not refs:
                    continue
                code = obj.body(sec)
                for f, owner, dep in wanted.get((length, code[0]), ()):
                    raw = node.read(f, length)
                    if not literal.matches(code, obj.rela(sec), raw):
                        continue
                    sites = None
                    for off, pos, add, ro, align in refs:
                        a = f+off+struct.unpack_from("<i", raw, off)[0]-pos-add
                        n = obj.secs[ro][4]
                        if (a in results or a % align or node.section(a) != ".rodata"
                                or node.section(a+n-1) != ".rodata" or any(taken[a:a+n])):
                            continue
                        body = obj.body(ro)
                        if body != node.read(a, n):
                            continue
                        if sites is None:
                            sites = {}
                            for i in cs.disasm(raw, f):
                                if i.disp_size != 4 or i.disp_offset+4 != i.size:
                                    continue
                                if any(op.type == capstone.x86.X86_OP_MEM and
                                       op.mem.base == capstone.x86.X86_REG_RIP for op in i.operands):
                                    sites[i.address-f+i.disp_offset] = i
                        i = sites.get(off)
                        if i is None or i.address+i.size+i.disp != a+pos+add+4:
                            continue
                        if body in (node.read(a-1, n), node.read(a+1, n)):
                            continue
                        for bit in (0, n//2, n-1):
                            bad = bytearray(body)
                            bad[bit] ^= 1
                            require(bp.compare_data(bad, body, [], {}, a)["raw_difference_offsets"]
                                    == [bit], "mutation")
                        record = dict(va=hex(a), size=n, build=k, consumer=hex(f), length=length,
                                      component=owner, dependency=dep, symbol=symbol,
                                      input_sha256=digest(code), section=obj.secs[ro][0],
                                      instruction=hex(i.address), raw=i.bytes.hex(), op=i.mnemonic,
                                      field=off, symbol_offset=pos, addend=add)
                        results[a] = record, body
                        taken[a:a+n] = b"\1" * n
        print(k, "cumulative", len(results), sum(len(b) for _, b in results.values()))
    oracle = [results[a] for a in (0x5f6aa0, 0x7d1a7f, 0x93e86e)]
    require(len({r["input_sha256"] for r, _ in oracle}) == 1 and
            len({r["raw"] for r, _ in oracle}) == 3 and
            len({body for _, body in oracle}) == 1, "oracle replicas")
    print("Oracle key at three VAs with distinct RIP operands and equal compiled contents")
    switch_path = HERE.with_name("RE-001-node115-decoder-switch-rodata") / "records.json"
    switches = json.loads(switch_path.read_bytes())
    require(switches["target_sha256"] == scan.SHA256, "switch target")
    readers = {r["consumer"]: r for r in switches["sections"]}
    shared = [r for r, _ in results.values() if r["consumer"] in readers]
    for r in shared:
        switch = readers[r["consumer"]]
        require(r["input_sha256"] == switch["input_sha256"] and r["length"] == switch["length"],
                "inconsistent unlinked consumer")
    for r, _ in oracle:
        require(r["consumer"] in readers, "missing oracle dispatch")
    print(len(shared), "inputs with", len({r["consumer"] for r in shared}), "shared switch consumers")
    codes, digits = results[0x486995]
    require(codes["consumer"] == "0x17982e0" and
            digits == b"".join(str(i).encode("ascii") for i in range(100, 1000)),
            "three-digit status codes")
    headers = results[0x49b438][1]
    require(len(headers) == 81*8 and headers == results[0x620800][1], "header lengths")
    require(headers[:16] == struct.pack("<QQ", 6, 14), "first two lengths")
    print("900 three-digit codes, two equal arrays of 81 header lengths")
    return results


def register(results, write, *, family="decoder-literal"):
    require(all(any(r["build"] == k for r, _ in results.values()) for k in BUILDS), "missing build")
    rows, records, data = [], [], bytearray()
    for a, (r, body) in sorted(results.items()):
        records.append(r)
        n = len(body)
        h = digest(body)
        rows.append(dict(id=f"node115-{family}-{a:x}", target="node115", component=r["component"],
                         label="Rust literal for " + r["consumer"],
                         section=".rodata", address=a, size=n, target_body_sha256=h,
                         source=dict(path=SOURCE, encoding="binary", offset=len(data), length=n,
                                     body_sha256=h),
                         source_kind="rustc 1.95.0 unmerged data",
                         boundary_basis="Complete relocation-free input section and PC32 reference",
                         evidence=REPORT, relocations=None))
        if r["dependency"]:
            rows[-1]["dependency"] = r["dependency"]
        data.extend(body)
    counts = Counter(r["consumer"] for r in records)
    stats = dict(bytes=len(data), sections=len(rows), consumers=len(counts),
                 distinct_payloads=len({digest(b) for _, b in results.values()}),
                 instructions=dict(Counter(r["op"] for r in records)))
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
    print("All input bytes equal without masks. Both shifts and three bit flips per section rejected.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--discover", action="store_true",
                        help="search all currently registered eligible functions")
    args = parser.parse_args()
    register(compare(args.out, args.discover), args.register)
