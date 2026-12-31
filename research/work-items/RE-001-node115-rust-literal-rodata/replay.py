"""Compare complete unmerged read-only objects via registered code and PC32."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.with_name("RE-001-node115-rust-dispatch-rodata")))
from dispatch import BUILDS, INDEX, bp, digest, fde_extents, objects, require, scan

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


def inputs(obj, sec):
    refs = []
    end = 0
    code = obj.body(sec)
    for off, kind, sym, add in obj.rela(sec):
        if (kind not in (2, 4, 9, 41, 42) or off < end or off+4 > len(code)
                or any(code[off:off+4])):
            return []
        end = off+4
        _, _, _, ro, value, _ = obj.syms[sym]
        if kind != 2 or not 0 < ro < len(obj.secs):
            continue
        name, typ, flags, _, size, _, align = obj.secs[ro]
        if (typ == 1 and flags == objects.ALLOC and size >= 8 and name.startswith(".rodata.")
                and not obj.rela(ro) and 0 <= value+add+4 < size):
            refs.append((off, value, add, ro, align))
    return refs


def matches(code, fields, target):
    end = 0
    for off, _, _, _ in fields:
        if code[end:off] != target[end:off]:
            return False
        end = off+4
    return code[end:] == target[end:]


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
    for k, harness in BUILDS.items():
        build = "b5-linked" if k == 5 else f"b{k}"
        folder = out / build / "x86_64-unknown-linux-gnu/release/deps"
        paths = sorted(folder.glob("*.o"))
        require(bool(paths), harness)
        for obj in objects.load(paths):
            for _, (symbol, _, _, sec, value, length) in obj.funcs:
                if value or length != obj.secs[sec][4]:
                    continue
                refs = inputs(obj, sec)
                if not refs:
                    continue
                code = obj.body(sec)
                for f, owner, dep in wanted.get((length, code[0]), ()):
                    raw = node.read(f, length)
                    if not matches(code, obj.rela(sec), raw):
                        continue
                    sites = None
                    for off, pos, add, ro, align in refs:
                        a = f+off+struct.unpack_from("<i", raw, off)[0]-pos-add
                        n = obj.secs[ro][4]
                        if (a == 0x950b00 or a in results or a % align or node.section(a) != ".rodata"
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
        print(k, harness, "cumulative", len(results), sum(len(b) for _, b in results.values()), flush=True)
    return results


def register(results, write):
    require(all(any(r["build"] == k for r, _ in results.values()) for k in BUILDS), "missing build")
    rows, records, data = [], [], bytearray()
    for a, (r, body) in sorted(results.items()):
        records.append(r)
        n = len(body)
        h = digest(body)
        rows.append(dict(id=f"node115-rust-literal-{a:x}", target="node115", component=r["component"],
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
    print("node #115", scan.SHA256, flush=True)
    print(stats, digest(data), flush=True)
    report = (json.dumps(dict(target_sha256=scan.SHA256, builds=BUILDS, metrics=stats,
                              sections=records), indent=1)+"\n").encode()
    index = json.loads((ROOT / INDEX).read_bytes(), object_pairs_hook=bp.unique_object)
    require(index["targets"]["node115"]["sha256"] == scan.SHA256, "target")
    shards = {}
    for row in rows:
        owner = "fp-" + row["component"]
        if "dependency" in row:
            owner = "dep-" + row["dependency"] + "-" + row["component"]
        path = f"research/data-windows/{owner}-rust-literal.json"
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
    print("All input bytes equal without masks. Both shifts and three bit flips per section rejected.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--discover", action="store_true",
                        help="search all currently registered eligible functions")
    args = parser.parse_args()
    register(compare(args.out, args.discover), args.register)
