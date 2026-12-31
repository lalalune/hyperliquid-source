"""Read-only zlib sections, switch cells and directly referenced pool units."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import struct
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.with_name("RE-002-node115-zlib-source-link")
sys.path.insert(0, str(PRIOR))
import rebuild as z
from rebuild import digest, require
import byte_progress as bp

BASE = 0x986340
INDEX = "research/data-windows.json"
SHARD = "research/data-windows/dep-native-libraries-zlib.json"
REPORT = (HERE / "records.json").relative_to(ROOT).as_posix()
POOL = (HERE / "pool.bin").relative_to(ROOT).as_posix()
TABLE = (PRIOR / "linked-tables.bin").relative_to(ROOT).as_posix()


def analyze(lib, tmp):
    for name, data in z.solve(lib, tmp).items():
        require((PRIOR / name).read_bytes() == data, "source rebuild " + name)
    q = json.loads((PRIOR / "linked-comparison.json").read_bytes())
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(node) == q["target_sha256"] == z.shared["TARGET"], "target")
    probe, lines = z.link(tmp, lib)
    section = probe.get_section_by_name(".rodata")
    raw, orig = section.data(), section["sh_addr"]
    compiled = (ROOT / TABLE).read_bytes()
    require(BASE == q["table_base"] and len(compiled) == 7348, "extent")
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    refs = defaultdict(list)
    starts = {}
    registry = {}
    for path in sorted((ROOT / "research/byte-windows").glob("dep-native-libraries-*.json")):
        registry.update({r["start"]: r for r in bp.load_registry(ROOT, path)["windows"]})
    fragments = {f["va"]: bytes.fromhex(f["value"]) for f in q["fragments"]}
    for fn in q["records"]:
        va = fn["start"]
        row = registry[va]
        require(row["dependency"] == "native-libraries" and row["target"] == "node115"
                and row["target_body_sha256"] == row["source"]["body_sha256"] == fn["sha256"]
                and row["end"] == va+fn["length"], "registered body")
        code = (PRIOR / "linked-code.bin").read_bytes()[fn["offset"]:fn["offset"]+fn["length"]]
        require(digest(code) == fn["sha256"], "linked code")
        insns = list(cs.disasm(code, va))
        require(sum(i.size for i in insns) == len(code), "partial decode")
        starts[fn["symbol"]] = {i.address for i in insns}
        rip = {i.address+i.disp_offset: i for i in insns if i.disp_offset and
               any(o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                   for o in i.operands)}
        for off, kind, _, dest in fn["fields"]:
            if dest in fragments or BASE <= dest < BASE+len(compiled):
                i = rip[off]
                require(kind in (2, 42) and i.address+i.size == off+4
                        and dest == off+4+i.disp, "RIP operand")
                refs[dest].append([hex(va), hex(i.address), i.bytes.hex(), kind])

    output = bytearray()
    parts = []
    cells = list(probe.get_section_by_name(".rela.rodata").iter_relocations())
    symbols = probe.get_section_by_name(".symtab")
    cases = []
    for line in lines:
        if "libz.a(" not in line or ":(.rodata." not in line:
            continue
        at, _, size, align, name = line.split()
        pos, n = int(at, 16), int(size, 16)
        pad = -(BASE+len(output)) % int(align)
        output.extend(bytes(pad))
        a = BASE+len(output)
        data = bytearray(raw[pos-orig:pos-orig+n])
        if name.endswith(":(.rodata.inflate)"):
            require(n == len(cells)*4 and a in refs, "inflate switch")
            for j, rel in enumerate(cells):
                off = j*4
                require(rel["r_info_type"] == 2 and rel["r_offset"] == pos+off, "PC32 cell")
                sym = symbols.get_symbol(rel["r_info_sym"])
                delta = sym["st_value"] + rel["r_addend"] - (a+off)
                require(a+delta in starts["inflate"], "case boundary")
                struct.pack_into("<i", data, off, delta)
                cases.append(hex(a+delta))
        output.extend(data)
        parts.append(dict(va=hex(a), input=name, size=n, fill=pad,
                          references={hex(d): refs[d] for d in sorted(refs) if a <= d < a+n}))
    require(len(cases) == 31 and output == compiled, "tables or switch")
    units = sorted((a, data) for a, data in fragments.items() if a in refs)
    require(len(units) == 30, "direct pool")
    require(set(refs) == {int(d, 16) for p in parts for d in p["references"]} | {a for a, _ in units},
            "unassigned operand")
    rows = []
    pool = bytearray()
    for a, data in units + [(BASE, compiled)]:
        n = len(data)
        h = digest(data)
        require(node[a:a+n] == data and node[a-1:a-1+n] != data != node[a+1:a+1+n], "raw or shift")
        for off in (0, n//2, n-1):
            bad = bytearray(data)
            bad[off] ^= 1
            require(bp.compare_data(bad, node[a:a+n], [], {}, a)["raw_difference_offsets"] == [off],
                    "mutation control")
        table = a == BASE
        rows.append(dict(id=f"node115-zlib-rodata-{a:x}", target="node115", component="foundation",
                         dependency="native-libraries", section=".rodata", address=a, size=n,
                         label="zlib static tables" if table else "zlib merged constant " + hex(a),
                         source_kind="GCC 13.3 libz-sys 1.1.22 and LLD 22.1.2",
                         target_body_sha256=h, evidence=REPORT, relocations=None,
                         boundary_basis="Input sections and fill" if table else "Complete merge unit",
                         source=dict(path=TABLE if table else POOL, encoding="binary",
                                     offset=0 if table else len(pool), length=n, body_sha256=h)))
        if not table:
            pool.extend(data)
    report = dict(target_sha256=digest(node), archive_sha256=z.LIB, sections=parts, cases=cases,
                  pool=[dict(va=hex(a), value=v.hex(), refs=refs[a]) for a, v in units],
                  excluded_no_direct_reference=[hex(a) for a in sorted(fragments.keys()-refs.keys())])
    print("node #115", digest(node), flush=True)
    print("archive", z.LIB, flush=True)
    print(len(parts), "sections,", sum(p["fill"] for p in parts), "fill bytes,",
          len(cases), "switch cells,", len(set(cases)), "distinct destinations", flush=True)
    print(len(units), "merge units,", len(pool), "bytes,", digest(pool), flush=True)
    print(sum(map(len, refs.values())), "references from",
          len({s[0] for group in refs.values() for s in group}), "consumers", flush=True)
    return rows, (json.dumps(report, indent=2)+"\n").encode(), bytes(pool)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lib", type=Path)
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as work:
        rows, report, pool = analyze(args.lib.resolve(), Path(work))
    index = json.loads((ROOT / INDEX).read_bytes(), object_pairs_hook=bp.unique_object)
    require(index["targets"]["node115"]["sha256"] == z.shared["TARGET"], "registry target")
    shard = dict(schema_version=1, windows=[], data_windows=rows)
    if args.register:
        (ROOT / REPORT).write_bytes(report)
        (ROOT / POOL).write_bytes(pool)
        (ROOT / SHARD).write_text(json.dumps(shard, indent=2)+"\n")
        index["evidence_sha256"].update({REPORT:digest(report), POOL:digest(pool),
                                        TABLE:digest((ROOT / TABLE).read_bytes())})
        if SHARD not in index.setdefault("shards", []):
            index["shards"].append(SHARD)
        (ROOT / INDEX).write_text(json.dumps(index, indent=2)+"\n")
    require((ROOT / REPORT).read_bytes() == report and (ROOT / POOL).read_bytes() == pool
            and bp.load_registry(ROOT, SHARD) == shard and SHARD in index["shards"], "drift")
    components = json.loads((ROOT / "research/components.json").read_bytes())["components"]
    coverage = bp.load_coverage(ROOT, INDEX, components)
    checked = [r for r in coverage["data_windows"] if r["evidence"] == REPORT]
    require(len(checked) == 31 and all(r["raw_equal"] and not r["relocation_bytes"]
            for r in checked), "coverage")
    print(sum(r["bytes"] for r in checked), "bytes raw equal, both shifts and three mutations rejected per window", flush=True)
