#!/usr/bin/env python3
"""Rebuild and compare node #115 revm-interpreter 41.0.0 instructions::contract::create, both instances.

0x4f07460 (1,658 bytes) is create::<true> (CREATE2) and 0x4f07ae0 (1,442 bytes) is create::<false> (CREATE); both are
reached only through the instruction table slots 0x649f648 and 0x649f620. The harness is the committed, unchanged
harness of RE-002-node115-revm-journal-entry-revert (revm 41.0.0, rustc 1.95.0, thin LTO, default release units).
The compiled bodies have the node lengths but differ outside the relocation fields (24 and 29 bytes), so these are unmatched
same-extent candidates; records.json lists every differing offset.

verify.py              check records.json and compiled.bin against the target and run the controls
verify.py --write      rebuild, then write compiled.bin and records.json
verify.py --rebuild    also reproduce the committed bodies from source
verify.py --register   write the windows into the registry shard
"""
import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HARNESS = ROOT / "research/work-items/RE-002-node115-revm-journal-entry-revert/harness/Cargo.toml"
SHARD = ROOT / "research/byte-windows/dep-vendored-revm-create.json"
SYMBOL = "_ZN16revm_interpreter12instructions8contract6create17h"
TABLE_SLOTS = {0x4f07460: 0x649f648, 0x4f07ae0: 0x649f620}
BODIES = [
    ["node115-revm-create2-4f07460", 0x4f07460, 0x4f07ada, "create::<true> (CREATE2)"],
    ["node115-revm-create-4f07ae0", 0x4f07ae0, 0x4f08082, "create::<false> (CREATE)"],
]
MAX_DIFFERENCES = 40


def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def label(kind, start, n):
    return ("revm-interpreter (41.0.0) instructions::contract::%s: pop value, offset and length, EIP-3860 initcode "
            "limit and gas when SHANGHAI is enabled, memory copy into Bytes, EIP-150 gas forwarding; unmatched "
            "same-extent candidate (same length, %d bytes differ outside relocations: the SHANGHAI compare is cmp 0xa/jb "
            "instead of cmp 9/jbe and two short cold blocks are in the other order, which also changes the displacements of the branches into them) (%#x)" % (kind, n, start))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Image:
    def __init__(self, data):
        require(digest(data) == TARGET_SHA, "Target digest differs")
        self.data = data
        self.sections = sections(data)
        rows = [s for s in self.sections if s["name"] == ".rela.dyn"]
        require(len(rows) == 1, "Expected one .rela.dyn")
        self.relative = {}
        for at in range(rows[0]["offset"], rows[0]["offset"] + rows[0]["size"], 24):
            slot, info, addend = struct.unpack_from("<QQq", data, at)
            if info & 0xffffffff == 8:
                self.relative[slot] = addend

    def read(self, va, size):
        for s in self.sections:
            if s["address"] and s["address"] <= va and va + size <= s["address"] + s["size"]:
                at = s["offset"] + va - s["address"]
                return self.data[at:at + size]
        raise ValueError(f"Unmapped {va:#x}")


def normal(name):
    name = re.sub(r"anon\.[0-9a-f]{32}\.", "anon.", name)
    name = re.sub(r"\.LCPI\d+_", ".LCPI_", name)
    return re.sub(r"\.llvm\.\d+$", "", re.sub(r"17h[0-9a-f]{16}E", "E", name))


def object_functions(path):
    """Return every FUNC body whose symbol starts with SYMBOL, with its named relocations."""
    data = path.read_bytes()
    if data[:4] != b"\x7fELF":
        return []
    shoff = struct.unpack_from("<Q", data, 40)[0]
    entsize, count, shstrndx = struct.unpack_from("<HHH", data, 58)
    heads = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * entsize) for i in range(count)]

    def body(i):
        return data[heads[i][4]:heads[i][4] + heads[i][5]]

    symtab = next((i for i, h in enumerate(heads) if h[1] == 2), None)
    if symtab is None:
        return []
    strings = body(heads[symtab][6])

    def name(at, table=strings):
        return table[at:table.index(b"\0", at)].decode()

    def raw(symbol):
        return name(symbol[0]) if symbol[1] & 15 != 3 else name(heads[symbol[3]][0], body(shstrndx))

    symbols = [struct.unpack_from("<IBBHQQ", body(symtab), at) for at in range(0, heads[symtab][5], 24)]
    found = []
    for s in symbols:
        if s[1] & 15 != 2 or not s[5] or not name(s[0]).startswith(SYMBOL):
            continue
        _, _, _, index, value, size = s
        relocations = []
        for i, head in enumerate(heads):
            if head[1] != 4 or head[7] != index:
                continue
            rows = body(i)
            for at in range(0, len(rows), 24):
                offset, info, addend = struct.unpack_from("<QQq", rows, at)
                if value <= offset < value + size:
                    relocations.append({"offset": offset - value, "width": 4, "kind": info & 0xffffffff,
                                        "addend": addend, "symbol": raw(symbols[info >> 32])})
        relocations.sort(key=lambda r: r["offset"])
        found.append((name(s[0]), body(index)[value:value + size], relocations))
    return found


def number_symbols(relocations):
    """Drop path-dependent hashes; number same-named symbols by first use."""
    groups, out = {}, []
    for r in relocations:
        short = normal(r["symbol"])
        seen = groups.setdefault(short, [])
        if r["symbol"] not in seen:
            seen.append(r["symbol"])
        out.append(dict(r, symbol=f"{short}#{seen.index(r['symbol']) + 1}"))
    return out


def rebuild():
    """Build the committed harness with save-temps; return one distinct body per BODIES size."""
    with tempfile.TemporaryDirectory(prefix="revm-create-tg-") as tmp_tg:
        env = dict(os.environ, RUSTFLAGS="-C save-temps", CARGO_TARGET_DIR=tmp_tg, CARGO_INCREMENTAL="0")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--quiet",
                        "--manifest-path", str(HARNESS), "-p", "revm_revert_cdylib"], check=True, env=env)
        by_size = {}
        for path in sorted((Path(tmp_tg) / "release/deps").glob("revm_revert_cdylib*.rcgu.o")):
            for _, raw_body, relocations in object_functions(path):
                item = (raw_body, number_symbols(relocations))
                kept = by_size.setdefault(len(raw_body), [])
                if item not in kept:
                    kept.append(item)
        out = []
        for row in BODIES:
            hits = by_size.get(row[2] - row[1], [])
            require(len(hits) == 1, f"Expected one distinct compiled body of {row[2] - row[1]} bytes, got {len(hits)}")
            out.append(hits[0])
        return out


def operands(image, start, relocations):
    """Within the body, every symbol selects one target value and distinct symbols distinct values."""
    bound = {}
    for r in relocations:
        field = start + r["offset"]
        raw = struct.unpack("<i", image.read(field, 4))[0]
        destination = field + raw - r["addend"]
        require(bound.setdefault(r["symbol"], destination) == destination, r["symbol"] + " selects two targets")
    require(len(set(bound.values())) == len(bound), "Two symbols select one target address")
    return {name: hex(va) for name, va in sorted(bound.items())}


def build_records(image, compiled):
    _, rows = eh_frame_records(image.data, image.sections)
    records, offset = [], 0
    for row, (raw_body, relocations) in zip(BODIES, compiled, strict=True):
        key, start, end, kind = row
        require([r["end"] for r in rows if r["start"] == start] == [end], f"{key} is not one complete FDE")
        require(image.relative.get(TABLE_SLOTS[start]) == start, f"{key}: table slot does not point at the body")
        require(all(r["kind"] in (2, 4, 9, 41, 42) for r in relocations), f"{key}: unexpected relocation kind")
        target = image.read(start, end - start)
        result = compare(raw_body, target, relocations)
        n = len(result["non_relocation_difference_offsets"])
        require(not result["relocation_qualified"] and 0 < n <= MAX_DIFFERENCES,
                f"{key}: expected an unmatched same-extent candidate, got {n} differences")
        records.append({
            "id": key, "label": label(kind, start, n), "component": "evm", "dependency": "vendored-crates",
            "start": start, "end": end, "source_offset": offset, "instruction_table_slot": hex(TABLE_SLOTS[start]),
            "target_body_sha256": digest(target), "source_body_sha256": digest(raw_body),
            "relocations": relocations, "operand_targets": operands(image, start, relocations),
            "comparison": result,
        })
        offset += len(raw_body)
    return {"schema_version": 1, "packet": PACKET.name,
            "target": {"path": "artifacts/node/115/hl-node", "sha256": TARGET_SHA},
            "harness": HARNESS.relative_to(ROOT).as_posix(), "records": records}


def load(recorded):
    data = (PACKET / "compiled.bin").read_bytes()
    require(len(data) == sum(r["end"] - r["start"] for r in recorded["records"]), "compiled.bin length differs")
    return [(data[r["source_offset"]:r["source_offset"] + r["end"] - r["start"]], r["relocations"])
            for r in recorded["records"]]


CONTROLS = (
    "flipped_byte_adds_difference",
    "truncated_body_rejected",
    "swapped_bodies_rejected",
    "shifted_target_not_qualified",
    "split_operand_binding_rejected",
)


def rejected(action):
    try:
        action()
    except ValueError:
        return True
    return False


def controls(image, compiled):
    (raw0, rels0), (raw1, _) = compiled
    start0 = BODIES[0][1]
    target0 = image.read(start0, len(raw0))
    base = len(compare(raw0, target0, rels0)["non_relocation_difference_offsets"])
    flipped = bytes([raw0[0] ^ 1]) + raw0[1:]
    split = [dict(r) for r in rels0]
    split[-1]["symbol"] = split[0]["symbol"]
    results = (
        len(compare(flipped, target0, rels0)["non_relocation_difference_offsets"]) == base + 1,
        rejected(lambda: compare(raw0[:-1], target0, rels0)),
        rejected(lambda: compare(raw1, target0, rels0)),
        len(compare(raw0, image.read(start0 + 16, len(raw0)), rels0)["non_relocation_difference_offsets"]) > 10 * base,
        rejected(lambda: operands(image, start0, split)),
    )
    for name, ok in zip(CONTROLS, results, strict=True):
        require(ok, f"Control failed: {name}")


def windows(recorded):
    rel = PACKET.relative_to(ROOT).as_posix()
    return [{
        "id": r["id"], "label": r["label"], "component": r["component"], "dependency": r["dependency"],
        "target": "node115", "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
        "source": {"path": f"{rel}/compiled.bin", "encoding": "binary", "offset": r["source_offset"],
                   "length": r["end"] - r["start"], "body_sha256": r["source_body_sha256"]},
        "source_kind": "rustc 1.95.0 ThinLTO cdylib build of revm 41.0.0 (revm-interpreter 41.0.0); compiled object body",
        "boundary_basis": "Complete .eh_frame .text FDE and post-ThinLTO STT_FUNC of equal length",
        "evidence": f"{rel}/records.json",
        "relocations": {"path": f"{rel}/records.json", "pointer": ["records", i, "relocations"]},
    } for i, r in enumerate(recorded["records"])]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="rebuild, then write compiled.bin and records.json")
    ap.add_argument("--rebuild", action="store_true", help="also reproduce the committed bodies from source")
    ap.add_argument("--register", action="store_true", help="write the windows into the registry shard")
    args = ap.parse_args()
    image = Image(TARGET.read_bytes())
    if args.write:
        compiled = rebuild()
        (PACKET / "compiled.bin").write_bytes(b"".join(b for b, _ in compiled))
        (PACKET / "records.json").write_text(json.dumps(build_records(image, compiled), indent=2) + "\n")
    recorded = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_216_2234)
    compiled = load(recorded)
    if args.rebuild:
        require(rebuild() == compiled, "Rebuild differs from the committed bodies")
    require(build_records(image, compiled) == recorded, "Recorded comparison differs")
    controls(image, compiled)
    if args.register:
        SHARD.write_text(json.dumps({"schema_version": 1, "windows": windows(recorded)}, indent=2) + "\n")
        index_path = ROOT / "research/byte-windows.json"
        index = json.loads(index_path.read_text())
        shard = SHARD.relative_to(ROOT).as_posix()
        if shard not in index["shards"]:
            index["shards"].append(shard)
        for name in ("compiled.bin", "records.json"):
            index["evidence_sha256"][f"{PACKET.relative_to(ROOT).as_posix()}/{name}"] = digest((PACKET / name).read_bytes())
        index_path.write_text(json.dumps(index, separators=(",", ":")) + "\n")
    for r in recorded["records"]:
        c = r["comparison"]
        print("CANDIDATE {:#x}..{:#x}: {} bytes, {} raw-equal, {} relocations, {} non-relocation bytes differ at {}".format(
            r["start"], r["end"], c["bytes"], c["raw_equal_bytes"], len(r["relocations"]),
            len(c["non_relocation_difference_offsets"]), c["non_relocation_difference_offsets"]))
    print(f"PASS {len(recorded['records'])} FDE candidates, {len(CONTROLS)} controls" + (", rebuilt" if args.rebuild else ""))


if __name__ == "__main__":
    main()
