"""Check every PC32 switch target and read-only section in the Zstd link."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import struct
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.with_name("RE-002-node115-zstd-source-link")
sys.path.insert(0, str(PRIOR))
import rebuild as z
from rebuild import require, digest
import byte_progress as bp

SOURCE = (PRIOR / "linked-rodata.bin").relative_to(ROOT).as_posix()
REPORT = (HERE / "records.json").relative_to(ROOT).as_posix()
SHARD = "research/data-windows/dep-native-libraries-zstd.json"
INDEX = "research/data-windows.json"
BASE = 0x980c84


def analyze(objects):
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    prior = json.loads((PRIOR / "linked-comparison.json").read_bytes())
    require(digest(node) == z.TARGET == prior["target_sha256"], "target digest")
    elf = ELFFile(BytesIO(node))
    ro, text = (elf.get_section_by_name(n) for n in (".rodata", ".text"))
    placed = {(r["unit"], r["section"]): r["va"] for r in prior["text_placements"]}
    sections = {(r["unit"], r["section"]): r for r in prior["rodata_sections"]}
    registry = {}
    for path in sorted((ROOT / "research/byte-windows").glob("dep-native-libraries-*.json")):
        registry.update({r["start"]: r for r in bp.load_registry(ROOT, path)["windows"]})
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    witnesses = defaultdict(list)
    boundaries = {}
    for (unit, func), va in placed.items():
        refs = [r for r in z.relocations(objects[unit], func) if (unit, r[3]) in sections]
        if not refs:
            continue
        row = registry[va]
        pos = text["sh_offset"] + va - text["sh_addr"]
        length = row["end"] - va
        raw = node[pos:pos+length]
        require(row["target"] == "node115" and row["dependency"] == "native-libraries"
                and row["source"]["body_sha256"] == row["target_body_sha256"] == digest(raw)
                and objects[unit].get_section_by_name(func)["sh_size"] == length, "consumer")
        insns = list(decoder.disasm(raw, va))
        require(sum(i.size for i in insns) == length, "partial decode")
        boundaries[va] = {i.address for i in insns}
        fields = {i.address+i.disp_offset: i for i in insns if i.disp_offset and
                  any(o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                      for o in i.operands)}
        for off, kind, _, section, value, addend in refs:
            i = fields[va+off]
            part = sections[unit, section]
            end = i.address+i.size
            relative = value + addend + end - (va + off)
            require(kind == 2 and 0 <= relative < part["bytes"]
                    and end + i.disp == part["va"] + relative, "wrong PC32 reference")
            witnesses[unit, section].append([va, i.address, i.bytes.hex(), relative])
    require(witnesses.keys() == sections.keys(), "unreferenced section")

    result = bytearray()
    records = []
    wrong_base = 0
    for (unit, name), part in sections.items():
        obj = objects[unit]
        section = obj.get_section_by_name(name)
        start = z.align(BASE+len(result), section["sh_addralign"])
        require(start == part["va"], "input order")
        fill = start - BASE - len(result)
        result.extend(bytes(fill))
        data = bytearray(section.data())
        refs = witnesses[unit, name]
        cells = z.relocations(obj, name)
        groups = {}
        if cells:
            require([r[0] for r in cells] == list(range(0, len(data), 4)), "cell coverage")
            bases = sorted({ref[-1] for ref in refs})
            require(bases[0] == 0 and all(b % 4 == 0 and b < len(data) for b in bases),
                    "invalid switch bases")
            groups = {start+b: [] for b in bases}
            for off, kind, _, func, value, addend in cells:
                origin = placed[unit, func]
                require(kind == 2 and origin in boundaries and not any(data[off:off+4]),
                        "unbound case")
                delta = origin + value + addend - (start + off)
                struct.pack_into("<i", data, off, delta)
                base = start + max(b for b in bases if b <= off)
                dest = base + delta
                require(dest in boundaries[origin] and
                        any(r[0] == origin and r[-1] == base-start for r in refs),
                        "case outside referencing function or inside an instruction")
                groups[base].append(hex(dest))
                wrong_base += (start + delta != dest)
        require(len(cells) == part["pc32_cells"] and digest(data) == part["sha256"],
                "input section mismatch")
        result.extend(data)
        records.append(dict(va=hex(start), unit=unit, section=name, fill=fill, size=len(data),
                            refs=[[hex(a), hex(i), raw, off] for a, i, raw, off in sorted(refs)],
                            cases={hex(k):v for k, v in groups.items()}))
    source = (ROOT / SOURCE).read_bytes()
    pos = ro["sh_offset"] + BASE - ro["sh_addr"]
    require(result == source == node[pos:pos+len(result)] and len(result) == 21980,
            "complete linked run")
    require(node[pos-4:pos-4+len(result)] != result != node[pos+4:pos+4+len(result)],
            "shift control")
    for off in (0, len(result)//2, len(result)-1):
        changed = result.copy()
        changed[off] ^= 1
        require(bp.compare_data(changed, source, [], {}, BASE)["raw_difference_offsets"] == [off],
                "mutation control")
    switches = [v for r in records for v in r["cases"].values()]
    metrics = dict(bytes=len(source), sections=len(records), functions=len(boundaries),
                   references=sum(map(len, witnesses.values())), fill=sum(r["fill"] for r in records),
                   switch_sections=sum(bool(r["cases"]) for r in records),
                   switch_bases=len(switches), cells=sum(map(len, switches)),
                   distinct_targets=len({a for v in switches for a in v}),
                   wrong_if_using_section_start=wrong_base)
    print(metrics, flush=True)
    return dict(target_sha256=z.TARGET, source_sha256=digest(source), file_offset=hex(pos),
                metrics=metrics, sections=records)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path)
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as out:
        objects = z.build(Path("/usr/bin"), Path(out), args.cache.resolve())
        for name, data in z.rebuild(objects).items():
            require((PRIOR / name).read_bytes() == data, name + " drift")
        result = analyze(objects)
    report = (json.dumps(result, indent=2) + "\n").encode()
    body = result["source_sha256"]
    row = dict(id="node115-zstd-rodata-980c84", target="node115", component="foundation",
               dependency="native-libraries", label="Zstandard static tables and switch offsets",
               section=".rodata", address=BASE, size=21980, target_body_sha256=body,
               source=dict(path=SOURCE, encoding="binary", offset=0, length=21980, body_sha256=body),
               source_kind="GCC 13.3 zstd-sys 2.0.13, PC32 linked at #115 VAs",
               boundary_basis="162 consecutive compiler sections with internal alignment fill",
               evidence=REPORT, relocations=None)
    index = json.loads((ROOT / INDEX).read_bytes(), object_pairs_hook=bp.unique_object)
    require(index["targets"]["node115"]["sha256"] == z.TARGET, "registry target")
    shard = dict(schema_version=1, windows=[], data_windows=[row])
    if args.register:
        (ROOT / REPORT).write_bytes(report)
        (ROOT / SHARD).parent.mkdir(exist_ok=True)
        (ROOT / SHARD).write_text(json.dumps(shard, indent=2) + "\n")
        index["evidence_sha256"].update({SOURCE:body, REPORT:digest(report)})
        if SHARD not in index.setdefault("shards", []):
            index["shards"].append(SHARD)
        (ROOT / INDEX).write_text(json.dumps(index, indent=2) + "\n")
    require((ROOT / REPORT).read_bytes() == report and bp.load_registry(ROOT, SHARD) == shard
            and SHARD in index["shards"], "registered evidence drift")
    components = json.loads((ROOT / "research/components.json").read_bytes())["components"]
    coverage = bp.load_coverage(ROOT, INDEX, components)
    checked, = [r for r in coverage["data_windows"] if r["id"] == row["id"]]
    require(checked["raw_equal_bytes"] == 21980 and checked["relocation_bytes"] == 0, "coverage")
    print("node #115", z.TARGET, flush=True)
    print("linked .rodata", body, "raw equal 21980/21980, no masks", flush=True)
    print("both 4-byte shifts and first, middle, last bit flips rejected", flush=True)


if __name__ == "__main__":
    main()
