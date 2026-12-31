"""Check GCC merge fragments through PC32 fields in registered jemalloc bodies."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import struct
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LINK = HERE.with_name("RE-002-node115-jemalloc-source-link")
sys.path[:0] = [str(ROOT/"tools"), str(LINK)]
import rebuild as j
import byte_progress as bp
from byte_progress import require, digest

INDEX = "research/data-windows.json"
SHARD = "research/data-windows/dep-native-libraries-jemalloc.json"
REPORT = (HERE / "records.json").relative_to(ROOT).as_posix()
SOURCE = (HERE / "compiled.bin").relative_to(ROOT).as_posix()


def main(directory, write):
    node = j.db.checked(ROOT/"artifacts/node/115/hl-node", j.db.prior.TARGET)
    elf = j.ELFFile(BytesIO(node))
    ro, text = [elf.get_section_by_name(s) for s in (".rodata", ".text")]
    blob = ro.data()
    rb, tb = ro["sh_addr"], text["sh_addr"]
    code = text.data()
    q = json.loads((LINK/"linked-comparison.json").read_bytes())
    lock = j.db.WAVE/"jemalloc061-stats-prof/Cargo.lock"
    require(q["target_sha256"] == digest(node) and digest(lock.read_bytes()) == j.LOCK, "inputs")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        probe, objects, _, merged, fp = j.probe(directory.resolve(), Path(tmp))
    pools, fragments, _ = j.merge_addresses(probe, merged, ro.data(), rb)
    require(fragments == q["merge_classes"], "linked fragments")
    print(j.db.prior.TARGET, "node #115", flush=True)
    print(fp, "live input hash, matches entire earlier build:", fp == q["live_inputs_sha256"], flush=True)
    by_va = {a:key for key, a in pools.items()}
    require(len(by_va) == len(pools), "distinct pool starts")
    windows = {r["start"]:r for r in bp.load_registry(ROOT,"research/byte-windows.json")["windows"]
               if r["target"] == "node115" and r.get("dependency") == "native-libraries"}
    frames = {(f["start"], f["end"]) for f in j.db.prior.fde_extents(node)[1]}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    linked = (LINK/"linked-code.bin").read_bytes()
    refs = defaultdict(list)
    wrong, omitted, interior = [], 0, 0
    for row in q["records"]:
        f, end = row["start"], row["end"]
        b, = row["builds"]
        obj = objects[b["unit"]]
        sec = obj.byname.get(".text."+b["symbol"])
        if not sec or digest(obj.data(sec)) != row["unlinked_sha256"]:
            wrong.append(hex(f))
            continue
        fields = [r for r in b["fields"] if r[3] in by_va]
        if not fields:
            continue
        raw = code[f-tb:end-tb]
        reg = windows[f]
        require((f, end) in frames and reg["end"] == end and reg["target_body_sha256"] == digest(raw)
                and raw == linked[row["offset"]:row["offset"]+len(raw)], "registered consumer")
        ins = {i.address+i.disp_offset-f:i for i in cs.disasm(raw, f) if i.disp_size == 4}
        rel = {r[0]:r for r in obj.relocations(sec)}
        for off, kind, _, a, add in fields:
            strings, width, data = by_va[a]
            if off not in ins or len(data) < 2:
                omitted += 1
                continue
            i = ins[off]
            _, typ, (_, _, owner, value), plus = rel[off]
            flags = obj.sec[owner][2]
            require(kind == typ == 2 and plus == add and flags & 16
                    and bool(flags & 32) == strings and obj.sec[owner][8] == width
                    and obj.data(owner)[value:value+len(data)] == data, "merge symbol")
            require(any(op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP
                        for op in i.operands) and struct.unpack_from("<i", raw, off)[0] == a+add-f-off,
                    "PC32 operand")
            delta = i.address+i.size+i.disp-a
            require(0 <= delta < len(data), "operand outside input")
            interior += bool(delta)
            refs[a].append([hex(f), hex(i.address), i.bytes.hex(), off, add, delta,
                            b["unit"], obj.names[owner], value])
    print(len(wrong), "source mismatches,", omitted, "omitted operands,", interior, "interior references", flush=True)
    print(len({r[0] for v in refs.values() for r in v}), "consumers,", sum(map(len, refs.values())), "xrefs", flush=True)
    rows, records, compiled = [], [], bytearray()
    for a, xrefs in sorted(refs.items()):
        strings, width, data = by_va[a]
        h, n = digest(data), len(data)
        pos = a-rb
        require((strings and data.index(0) == n-1 or not strings and n == width)
                and a % width == 0 and blob[pos:pos+n] == data, "unit extent")
        for delta in (-1, 1):
            require(blob[pos+delta:pos+delta+n] != data, "shift")
        for off in {0, n//2, n-1}:
            bad = bytearray(data)
            bad[off] ^= 1
            require(bp.compare_data(bad, data, [], {}, a)["raw_difference_offsets"] == [off],
                    "bit control")
        records.append(dict(address=hex(a), size=n, strings=strings, width=width, sha256=h, refs=xrefs))
        rows.append(dict(id=f"node115-jemalloc-pool-{a:x}", target="node115", component="foundation",
                         dependency="native-libraries", section=".rodata", address=a, size=n,
                         target_body_sha256=h, source_kind="tikv-jemalloc-sys 0.6.1 GCC 13.3",
                         label="jemalloc "+("string" if strings else "constant")+f" at {a:#x}",
                         boundary_basis="Whole SHF_MERGE unit with PC32 reference",
                         evidence=REPORT, relocations=None,
                         source=dict(path=SOURCE, encoding="binary", offset=len(compiled),
                                     length=n, body_sha256=h)))
        compiled.extend(data)
    print(hex(min(refs)), hex(max(refs)), "first and last starts", flush=True)
    print(len(rows), "units,", len(compiled), "bytes", flush=True)
    print(digest(compiled), "compiled.bin", flush=True)
    report = (json.dumps(dict(target_sha256=q["target_sha256"], input_sha256=fp,
                              mismatched_bodies=wrong, fragments=records),
                         separators=(",", ":"))+"\n").encode()
    index = json.loads((ROOT / INDEX).read_bytes(), object_pairs_hook=bp.unique_object)
    require(index["targets"]["node115"]["sha256"] == j.db.prior.TARGET, "target")
    shard = dict(schema_version=1, windows=[], data_windows=rows)
    if write:
        (ROOT / SOURCE).write_bytes(compiled)
        (ROOT / REPORT).write_bytes(report)
        (ROOT / SHARD).write_text(json.dumps(shard, indent=2)+"\n")
        index["evidence_sha256"].update({SOURCE:digest(compiled), REPORT:digest(report)})
        if SHARD not in index.setdefault("shards", []):
            index["shards"].append(SHARD)
        (ROOT / INDEX).write_text(json.dumps(index, indent=2)+"\n")
    require((ROOT / SOURCE).read_bytes() == compiled and (ROOT / REPORT).read_bytes() == report
            and bp.load_registry(ROOT, SHARD) == shard and SHARD in index["shards"], "replay")
    components = json.loads((ROOT / "research/components.json").read_bytes())["components"]
    coverage = bp.load_coverage(ROOT, INDEX, components)
    checked = [r for r in coverage["data_windows"] if r["evidence"] == REPORT]
    require(len(checked) == len(rows) and all(r["raw_equal"] and not r["relocation_bytes"]
            for r in checked), "coverage")
    print("Raw equal without masks. Both shifts and selected bit flips rejected for every section.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    main(args.directory, args.register)
