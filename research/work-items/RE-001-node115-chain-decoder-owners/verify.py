#!/usr/bin/env python3
"""Statically identify three four-variant decoders and check their owners.

The captured node is read as ELF data, never executed. A shared compiled body
establishes shape only; the specialized variant_seed callee and its relocated
variant-name table establish which enum each target copy decodes.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = ROOT / "research/work-items/RE-001-node115-chain-decoder-owners"
TARGET = ROOT / "artifacts/node/115/hl-node"
COMPARISON = ROOT / "research/work-items/RE-010-alt-action-deserializers/comparison.json"
OWNER_PACKET = ROOT / "research/work-items/RE-001-node115-function-owners"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ANALYSIS_BASE = "ac908aa9d3e83fbe34f5bd79c3866ecd06d0e998"

CASES = (
    {
        "start": 0x23C1930,
        "window_id": "node115-alt-action-deserialize-23c1930",
        "type": "ProposalCategory",  # target text, tied to this name list in RE-001-node115-unit-enum-type-ties
        "harness_type": "GovCategory",
        "variant_seed": 0x1FA6A00,
        "visit_str": 0x23C2FB0,
        "visit_bytes": 0x23C2A40,
        "variants": ["accelerated", "constitutional", "ecosystem", "electoral"],
        "old_component": "action-wire",
        "new_component": "staking",
        "new_label": "staking <ProposalCategory as Deserialize>::deserialize::__Visitor::visit_enum, serde owned Content (0x23c1930)",
        "verdict": "moved",
    },
    {
        "start": 0x268FE60,
        "window_id": "node115-alt-action-deserialize-268fe60",
        "type": "Chain",
        "variant_seed": 0x1FA8DF0,
        "visit_str": 0x2690CD0,
        "visit_bytes": 0x26909A0,
        "variants": ["Local", "Sandbox", "Testnet", "Mainnet"],
        "old_component": "action-wire",
        "new_component": "constants",
        "new_label": "Deserialize for Chain",
        "verdict": "moved",
    },
    {
        "start": 0x2690710,
        "window_id": "node115-alt-action-deserialize-2690710",
        "type": "BoleOperation",
        "variant_seed": 0x1FB06E0,
        "visit_str": 0x2691210,
        "visit_bytes": 0x2690FB0,
        "variants": ["borrow", "supply", "repay", "withdraw"],
        "old_component": "action-wire",
        "new_component": "exchange",
        "new_label": "Deserialize for BoleOperation",
        "verdict": "moved",
    },
)


class Image:
    def __init__(self, path: Path):
        self.data = path.read_bytes()
        if self.data[:4] != b"\x7fELF" or self.data[4:6] != b"\x02\x01":
            raise ValueError("expected a little-endian ELF64 image")
        phoff = struct.unpack_from("<Q", self.data, 32)[0]
        phentsize = struct.unpack_from("<H", self.data, 54)[0]
        phnum = struct.unpack_from("<H", self.data, 56)[0]
        self.loads = []
        for index in range(phnum):
            fields = struct.unpack_from("<IIQQQQQQ", self.data, phoff + index * phentsize)
            kind, _flags, offset, va, _pa, file_size, _mem_size, _align = fields
            if kind == 1:
                self.loads.append((va, va + file_size, offset))

    def read(self, va: int, size: int) -> bytes:
        for low, high, offset in self.loads:
            if low <= va and va + size <= high:
                begin = offset + va - low
                return self.data[begin:begin + size]
        raise ValueError(f"unmapped file-backed VA range {va:#x}+{size:#x}")

    def pc32(self, instruction_va: int, operand_offset: int) -> int:
        displacement = struct.unpack("<i", self.read(instruction_va + operand_offset, 4))[0]
        return instruction_va + operand_offset + 4 + displacement


def relative_relocations(target: Path) -> dict[int, int]:
    text = subprocess.check_output(["readelf", "-rW", str(target)], text=True)
    result = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[2] == "R_X86_64_RELATIVE":
            result[int(fields[0], 16)] = int(fields[-1], 16)
    return result


def tsv_rows(path: Path) -> list[dict[str, str]]:
    with path.open(newline="") as handle:
        return list(csv.DictReader(handle, delimiter="\t"))


def build() -> dict:
    digest = hashlib.sha256(TARGET.read_bytes()).hexdigest()
    assert digest == TARGET_SHA256, digest
    image = Image(TARGET)
    relocations = relative_relocations(TARGET)
    comparison = json.loads(COMPARISON.read_text())
    records_by_start = {record["start"]: record for record in comparison["records"]}

    sys.path.insert(0, str(ROOT / "tools"))
    try:
        import byte_progress
        registry = byte_progress.load_registry(ROOT)["windows"]
    finally:
        sys.path.remove(str(ROOT / "tools"))
    windows = {window["id"]: window for window in registry}
    moved = {row["window_id"]: row for row in tsv_rows(OWNER_PACKET / "moved-windows.tsv")}
    reviews = {row["window_id"]: row for row in tsv_rows(OWNER_PACKET / "move-review.tsv")}

    observed_cases = []
    for case in CASES:
        start = case["start"]
        outer_record = records_by_start[start]
        outer_source = comparison["sources"][outer_record["source"]]
        assert "types..Chain$GT$" in outer_source["symbol"]
        assert outer_record["basis"] == "literals"
        assert outer_record["end"] - start == 643

        variant_seed = image.pc32(start, 22)
        visit_str = image.pc32(variant_seed, 119)
        visit_bytes = image.pc32(variant_seed, 142)
        assert variant_seed == case["variant_seed"]
        assert visit_str == case["visit_str"]
        assert visit_bytes == case["visit_bytes"]
        assert image.pc32(variant_seed, 172) == visit_bytes
        assert image.pc32(variant_seed, 238) == visit_str

        visitor_record = records_by_start[visit_str]
        visitor_source = comparison["sources"][visitor_record["source"]]
        assert f"types..{case.get('harness_type', case['type'])}$GT$" in visitor_source["symbol"]
        string_sites = [
            (relocation, reference)
            for relocation, reference in zip(visitor_source["relocations"], visitor_source["refers"])
            if reference[0] == "strings"
        ]
        assert len(string_sites) == 1
        relocation, reference = string_sites[0]
        expected_hex = [value.encode().hex() for value in case["variants"]]
        assert reference[1] == expected_hex
        table = image.pc32(visit_str, relocation["offset"])
        variants = []
        for index, expected in enumerate(case["variants"]):
            cell = table + 16 * index
            pointer = relocations[cell]
            length = struct.unpack("<Q", image.read(cell + 8, 8))[0]
            text = image.read(pointer, length).decode("ascii")
            assert text == expected
            variants.append({"table_cell": f"{cell:#x}", "text_va": f"{pointer:#x}", "length": length, "text": text})

        window = windows[case["window_id"]]
        assert window["start"] == start
        assert window["end"] == start + 643
        assert window["component"] == case["new_component"]
        assert window["label"] == case["new_label"]
        assert window.get("dependency") is None
        assert hashlib.sha256(image.read(start, 643)).hexdigest() == window["target_body_sha256"]

        ledger = moved[case["window_id"]]
        assert ledger["old_component"] == case["old_component"]
        assert ledger["new_component"] == case["new_component"]
        assert ledger["old_label"] == "Deserialize for Chain"
        review = reviews[case["window_id"]]
        assert review["verdict"] == case["verdict"]
        assert review["owner"] == "component:" + case["new_component"]

        observed_cases.append({
            "window_id": case["window_id"],
            "start_va": f"{start:#x}",
            "end_va": f"{start + 643:#x}",
            "size": 643,
            "target_body_sha256": window["target_body_sha256"],
            "outer_comparison": {"source_index": outer_record["source"], "basis": "shared four-unit-variant body; shape only"},
            "variant_seed_va": f"{variant_seed:#x}",
            "visit_str_va": f"{visit_str:#x}",
            "visit_bytes_va": f"{visit_bytes:#x}",
            "visitor_comparison": {"source_index": visitor_record["source"], "basis": visitor_record["basis"]},
            "identified_type": case["type"],
            "variant_table_va": f"{table:#x}",
            "variants": variants,
            "old_component": case["old_component"],
            "new_component": case["new_component"],
            "old_label": "Deserialize for Chain",
            "new_label": case["new_label"],
            "verdict": case["verdict"],
        })

    assert len({case["identified_type"] for case in observed_cases}) == 3
    assert sum(case["identified_type"] == "Chain" for case in observed_cases) == 1
    return {
        "task": "RE-001 / issue #11362: identify three four-variant decoder windows",
        "target": "Linux x86-64 hl-node #115",
        "target_sha256": digest,
        "analysis_base_commit": ANALYSIS_BASE,
        "address_coordinate": "original ELF virtual addresses; file-backed PT_LOAD data",
        "execution": "none; static ELF, disassembly and relocation parsing only",
        "tool": {"readelf": subprocess.check_output(["readelf", "--version"], text=True).splitlines()[0]},
        "cases": observed_cases,
        "negative_control": "All three outer windows use one shared comparison source, but their specialized callees resolve to three different literal tables. The shared outer body alone cannot name a type or owner.",
        "scope_limit": "Only these three windows are reviewed. Other same-shape copies and all acceptance gates remain unchanged and unclaimed.",
    }


EXPECTED_TARGET_RELOCATIONS_TXT_EXACT = ['000000000642f1a0  0000000000000008 R_X86_64_RELATIVE                         5ed465', '000000000642f1b0  0000000000000008 R_X86_64_RELATIVE                         5ed470', '000000000642f1c0  0000000000000008 R_X86_64_RELATIVE                         5ed47e', '000000000642f1d0  0000000000000008 R_X86_64_RELATIVE                         5ed487', '0000000006437328  0000000000000008 R_X86_64_RELATIVE                         5f3ef8', '0000000006437338  0000000000000008 R_X86_64_RELATIVE                         5f3efd', '0000000006437348  0000000000000008 R_X86_64_RELATIVE                         5f3f04', '0000000006437358  0000000000000008 R_X86_64_RELATIVE                         5f3f0b', '0000000006437378  0000000000000008 R_X86_64_RELATIVE                         5f3fa5', '0000000006437388  0000000000000008 R_X86_64_RELATIVE                         5f3fab', '0000000006437398  0000000000000008 R_X86_64_RELATIVE                         5f3fb1', '00000000064373a8  0000000000000008 R_X86_64_RELATIVE                         4591a0']

def target_relocations_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_TARGET_RELOCATIONS_TXT_EXACT else 'target-relocations.txt'


def main() -> None:
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if target_relocations_txt_exact_mismatch(open(_exact_dir / 'target-relocations.txt').read().splitlines()):
        raise AssertionError('target-relocations.txt exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="regenerate records.json from the authenticated target")
    args = parser.parse_args()
    observed = build()
    rendered = json.dumps(observed, indent=2) + "\n"
    output = PACKET / "records.json"
    if args.write:
        output.write_text(rendered)
    else:
        assert output.read_text() == rendered, "records.json differs; rerun with --write and inspect the diff"
    print(json.dumps({
        "target_sha256": observed["target_sha256"],
        "windows": len(observed["cases"]),
        "types": [case["identified_type"] for case in observed["cases"]],
        "moves": sum(case["verdict"] == "moved" for case in observed["cases"]),
        "kept": sum(case["verdict"] == "kept" for case in observed["cases"]),
        "static_only": True,
    }, sort_keys=True))


if __name__ == "__main__":
    main()
