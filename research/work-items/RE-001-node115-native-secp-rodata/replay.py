"""Rebuild native .rodata independently of #115 placement and check live references."""
import argparse
from collections import Counter, defaultdict
from io import BytesIO
import json
from pathlib import Path
import sys
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.with_name("RE-002-node115-secp-c-link")
sys.path.insert(0, str(PRIOR))
import rebuild as link
from rebuild import require, digest
import byte_progress

BASE = 0x9880e0
END = 0xb9dd00
DATA = "research/data-windows.json"
SHARD = "research/data-windows/dep-native-libraries-secp.json"
SOURCE = (HERE / "compiled.bin").relative_to(ROOT).as_posix()
REPORT = (HERE / "records.json").relative_to(ROOT).as_posix()


def compile_data(cache, work, lld, prior):
    _, objects, inputs = link.compile_objects(cache, "/usr/bin/gcc", work)
    require(inputs == prior["sources"], "source revisions or flags")
    # Garbage collection requires the same code roots. Give the external symbols
    # arbitrary distinct addresses; never pass a node address to the linker.
    imports = {s: 0x6800000 + i * 16 for i, s in enumerate(prior["imports"])}
    callbacks = {s: {"va": 0x5800000 + i * 128} for i, s in enumerate(prior["callbacks"])}
    trial = link.link(lld, objects, work, imports, callbacks,
                      (0x6000000, 0x900000, 0x7000000), {}, [])
    ro = trial.get_section_by_name(".rodata")
    block = ro.data()
    require(len(block) == END - BASE and digest(block) == prior["rodata_sha256"], "link drift")
    require(not any(ro["sh_addr"] <= va < ro["sh_addr"] + len(block)
                    for va in link.relative(trial)), "dynamic pointer in compiler data")
    return trial, objects, block, link.collect_literals(trial, objects)


def objects_by_address(trial, objects, block):
    # Local symbol names may repeat between translation units. Resolve each by
    # its actual input section in object order, checking the linked symbol too.
    symbols = Counter((s["st_value"] - 0x900000, s.name, s["st_size"])
                      for s in trial.get_section_by_name(".symtab").iter_symbols()
                      if s["st_info"]["type"] == "STT_OBJECT" and s["st_shndx"] == trial.get_section_index(".rodata"))
    live = {s for _, s, _ in symbols}
    result, cursor = {}, 0
    for path in objects:
        obj = link.elf(path)
        for section in obj.iter_sections():
            name = section.name.removeprefix(".rodata.")
            if name not in live or name == section.name:
                continue
            align = section["sh_addralign"]
            offset = (cursor + align - 1) // align * align
            data = section.data()
            key = (offset, name, len(data))
            require(symbols[key] == 1 and not obj.get_section_by_name(".rela" + section.name),
                    "unexpected symbol placement or relocation")
            require(not any(block[cursor:offset]) and block[offset:offset+len(data)] == data,
                    "input section or alignment fill mismatch")
            del symbols[key]
            result[BASE + offset] = dict(symbol=name, object=path.name, size=len(data),
                                         fill_before=offset-cursor, sha256=digest(data))
            cursor = offset + len(data)
    require(not symbols and cursor == len(block), "incomplete .rodata attribution")
    return result


def references(node, trial, objects, prior, parts, literals, placement):
    code = node.get_section_by_name(".text")
    slots = link.relative(node)
    registry = byte_progress.load_registry(ROOT, "research/byte-windows/dep-native-libraries-02.json")
    windows = {w["start"]: w for w in registry["windows"]}
    records = {r["symbol"]: r for r in prior["records"]}
    require(set(records) == set(link.symbols(trial)), "different live functions")
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    refs = defaultdict(list)
    seen = set()
    for path in objects:
        local = {".rodata." + item["symbol"]: va for va, item in parts.items()
                 if item["object"] == path.name}
        tables = {item["symbol"]: va for va, item in parts.items()
                  if item["object"].startswith("precomputed")}
        for name, (body, _, fields) in link.signatures(link.elf(path)).items():
            if name not in records:
                continue
            rec = records[name]
            start = rec["start"]
            row = windows[start]
            target = link.read(code, start, len(body))
            require(row["end"] == rec["end"] == start + len(body)
                    and row["target"] == "node115" and row["dependency"] == "native-libraries"
                    and row["source"]["body_sha256"] == row["target_body_sha256"] == digest(target)
                    and digest(target) == rec["sha256"] and digest(body) == rec["unlinked_sha256"],
                    "consumer identity")
            seen.add(start)
            insns = {i.address + i.disp_offset: i for i in decoder.disasm(target, start)
                     if i.disp_offset and any(op.type == cs.x86.X86_OP_MEM
                     and op.mem.base == cs.x86.X86_REG_RIP for op in i.operands)}
            for offset, kind, symbol, addend in fields:
                if symbol.startswith(".LC"):
                    va = placement[literals[path, symbol][0]]
                elif symbol.startswith(".rodata."):
                    va = local[symbol]
                elif symbol in tables:
                    va = tables[symbol]
                else:
                    continue
                field = start + offset
                ins = insns[field]
                direct = ins.address + ins.size + ins.disp
                require(kind in (2, 42) and field + 4 == ins.address + ins.size,
                        "unexpected RIP displacement")
                through_slot = kind == 42 and ins.mnemonic in ("mov", "add")
                address = slots[direct] if through_slot else direct
                require((kind == 2 or through_slot or ins.mnemonic == "lea")
                        and address == va + addend + 4, f"wrong object reference {hex(field)} {symbol} {ins.mnemonic} {hex(address)} {hex(va)} {addend}")
                refs[va].append([hex(start), hex(ins.address), ins.bytes.hex(), symbol, kind,
                                 addend, hex(direct), hex(address)])
    require(len(seen) == len(records) == 103 and set(refs) == set(parts) | set(placement.values()),
            "missing object or consumer")
    return refs


def compare(cache, work, lld):
    prior = json.loads((PRIOR / "linked-comparison.json").read_bytes())
    trial, objects, block, literals = compile_data(cache, work, lld, prior)
    parts = objects_by_address(trial, objects, block)
    capture = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(capture) == link.TARGET == prior["target_sha256"], "node #115")
    node = ELFFile(BytesIO(capture))
    ro = node.get_section_by_name(".rodata")
    require(link.occurrences(ro, block) == [BASE], "block placement")
    placement, _ = link.place_literals(ro, literals)
    refs = references(node, trial, objects, prior, parts, literals, placement)
    chunks = [(BASE, block, "static tables and aligned constants")]
    chunks += [(placement[data], data, {1: "string", 8: "u64 pool", 16: "vector pool"}[unit])
               for data, unit, _ in set(literals.values())]
    blob = bytearray()
    rows, comparisons = [], []
    end = 0
    for va, data, label in sorted(chunks):
        require(va >= end, "overlap")
        end = va + len(data)
        target = link.read(ro, va, len(data))
        require(target == data, "raw comparison")
        for pos in {0, len(data)//2, len(data)-1}:
            changed = bytearray(data)
            changed[pos] ^= 1
            require(not byte_progress.compare_data(changed, target, [], {}, va)["raw_equal"],
                    "bit flip accepted")
        require(link.read(ro, va-1, len(data)) != data and link.read(ro, va+1, len(data)) != data,
                "ambiguous one-byte shift")
        comparisons.append(dict(va=hex(va), file_offset=hex(ro["sh_offset"]+va-ro["sh_addr"]),
                                size=len(data), raw_equal=len(data), sha256=digest(data),
                                raw_hex=data.hex() if va != BASE else None))
        rows.append(dict(id=f"node115-native-secp-rodata-{va:x}", label=f"secp256k1-sys {label}",
                         component="foundation", dependency="native-libraries", target="node115",
                         section=".rodata", address=va, size=len(data), target_body_sha256=digest(target),
                         source=dict(path=SOURCE, encoding="binary", offset=len(blob),
                                     length=len(data), body_sha256=digest(data)),
                         source_kind="GCC 13.3 / rust-lld 1.95.0 toolchain",
                         boundary_basis="Complete GC-linked .rodata" if va == BASE
                         else "Complete GCC merge unit or NUL-terminated literal",
                         evidence=REPORT, relocations=None))
        blob.extend(data)
    report = dict(target_sha256=link.TARGET, source_archives=link.ARCHIVES,
                  compiled_sha256=digest(blob), raw_equal_bytes=len(blob), windows=comparisons,
                  block_objects={hex(k): v for k, v in parts.items()},
                  ref_columns=["function", "instruction", "bytes", "symbol", "type", "addend",
                               "rip_destination", "resolved_address"],
                  references={hex(k): sorted(v) for k, v in sorted(refs.items())})
    return bytes(blob), (json.dumps(report, indent=2) + "\n").encode(), rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path)
    parser.add_argument("lld", type=Path)
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        blob, report, rows = compare(args.cache.resolve(), Path(folder), args.lld.resolve())
    outputs = {SOURCE: blob, REPORT: report}
    pins = {p: digest(data) for p, data in outputs.items()}
    index = json.loads((ROOT / DATA).read_bytes(), object_pairs_hook=byte_progress.unique_object)
    require(index["targets"]["node115"]["sha256"] == link.TARGET, "registry target")
    shard = dict(schema_version=1, windows=[], data_windows=rows)
    if args.register:
        for path, data in outputs.items():
            (ROOT / path).write_bytes(data)
        (ROOT / SHARD).parent.mkdir(exist_ok=True)
        (ROOT / SHARD).write_text(json.dumps(shard, indent=2) + "\n")
        index["evidence_sha256"].update(pins)
        if SHARD not in index.setdefault("shards", []):
            index["shards"].append(SHARD)
        (ROOT / DATA).write_text(json.dumps(index, indent=2) + "\n")
    for path, data in outputs.items():
        require((ROOT / path).read_bytes() == data and index["evidence_sha256"][path] == pins[path],
                "evidence drift: " + path)
    require(SHARD in index["shards"] and byte_progress.load_registry(ROOT, SHARD) == shard,
            "data shard drift")
    components = json.loads((ROOT / "research/components.json").read_bytes())["components"]
    coverage = byte_progress.load_coverage(ROOT, DATA, components)
    checked = [r for r in coverage["data_windows"] if r["evidence"] == REPORT]
    require(len(checked) == len(rows) and sum(r["raw_equal_bytes"] for r in checked) == len(blob)
            and all(r["raw_equal"] and not r["relocation_bytes"] for r in checked), "coverage drift")
    result = json.loads(report)
    refs = [r for group in result["references"].values() for r in group]
    print("node #115", link.TARGET, flush=True)
    print(len(checked), "windows,", len(blob), "raw equal bytes, 0 masked", digest(blob), flush=True)
    print(len(result["block_objects"]), "objects,", len(rows)-1, "merged constants", flush=True)
    print(len(refs), "references from", len({r[0] for r in refs}), "registered functions", flush=True)
    print("RELA types", sorted(Counter(r[4] for r in refs).items()), flush=True)
    print("first/middle/last flips and +/-1 byte shifts rejected for all windows", flush=True)


if __name__ == "__main__":
    main()
