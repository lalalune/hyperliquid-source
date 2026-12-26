#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Rebuild and verify the bounded node #115 VecDeque sizing investigation.

Only independently authored Rust is compiled. The target is read statically and
is never executed. No Cargo invocation, network access, or repository Python
module is required. Default mode rebuilds twice and compares every generated
artifact byte-for-byte with the retained evidence; --write refreshes it.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
from pathlib import Path

import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools import __version__ as ELFTOOLS_VERSION
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
TARGET_PATH = ROOT / "artifacts/node/115/hl-node"
WORK = ROOT / "work/i11388-bincode-vecdeque/replay"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
TARGET_FDES = {
    "main": (0x24E8860, 0x24E8A78, "000743fc"),
    "array": (0x2788050, 0x27880E7, "000b126c"),
    "varint": (0x29360E0, 0x293617B, "000c8148"),
}
CANDIDATES = (
    ("direct_static", "model.rs", "static", 430),
    ("direct_pic", "model.rs", "pic", 481),
    ("iterator_copied_pic", "variants/iterator_copied.rs", "pic", 610),
    ("whole_element_copy_pic", "variants/whole_element_copy.rs", "pic", 562),
    # Artificial opaque-temporary control only; not source-backed reconstruction.
    ("opaque_temporary_static", "variants/opaque_temporary.rs", "static", 539),
)
EXPECTED_HELPER_BYTES = {"static": 151, "pic": 155}
EXPECTED_VARINT_BYTES = {"static": 135, "pic": 138}
RELOCATION_NAMES = {
    2: "R_X86_64_PC32", 4: "R_X86_64_PLT32", 9: "R_X86_64_GOTPCREL",
    10: "R_X86_64_GOTPCRELX", 11: "R_X86_64_REX_GOTPCRELX",
}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def json_bytes(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def run(args: list[str], *, cwd: Path | None = None) -> str:
    env = os.environ.copy()
    env.update({"CARGO_NET_OFFLINE": "true", "SOURCE_DATE_EPOCH": "0", "TZ": "UTC"})
    proc = subprocess.run(args, cwd=cwd, env=env, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, check=False)
    if proc.returncode:
        raise RuntimeError(f"command failed ({proc.returncode}): {' '.join(args)}\n{proc.stdout}{proc.stderr}")
    return proc.stdout


def target_reader(data: bytes):
    elf = ELFFile(io.BytesIO(data))

    def read_va(address: int, length: int) -> bytes:
        for segment in elf.iter_segments():
            if segment["p_type"] != "PT_LOAD":
                continue
            start = segment["p_vaddr"]
            if start <= address and address + length <= start + segment["p_filesz"]:
                offset = segment["p_offset"] + address - start
                return data[offset:offset + length]
        raise AssertionError(f"unmapped target range {address:#x} + {length:#x}")

    return elf, read_va


def parse_frame_dump(text: str, allow_duplicate_start: bool = False) -> tuple[dict[int, dict], dict[int, str]]:
    lines = text.splitlines()
    fdes: dict[int, dict] = {}
    cies: dict[int, str] = {}
    fde_re = re.compile(
        r"^([0-9a-f]+) [0-9a-f]+ ([0-9a-f]+) FDE cie=([0-9a-f]+) "
        r"pc=([0-9a-f]+)\.\.([0-9a-f]+)"
    )
    cie_re = re.compile(r"^([0-9a-f]+) [0-9a-f]+ [0-9a-f]+ CIE(?: |$)")
    for index, line in enumerate(lines):
        end = index + 1
        while end < len(lines) and lines[end].strip():
            end += 1
        block = "\n".join(lines[index:end])
        match = fde_re.match(line)
        if match:
            offset, cie_pointer, start, finish = (int(match.group(i), 16) for i in (1, 3, 4, 5))
            key = start
            if key in fdes:
                # Relocatable objects legitimately have many section-relative FDEs at zero.
                require(allow_duplicate_start, f"duplicate FDE at {start:#x}")
                key = -offset
                require(key not in fdes, f"duplicate FDE record offset {offset:#x}")
            fdes[key] = {
                "offset": f"{offset:08x}", "cie_pointer": f"{cie_pointer:08x}",
                "start": start, "end": finish, "block": block,
            }
        match = cie_re.match(line)
        if match:
            cies[int(match.group(1), 16)] = block
    return fdes, cies


def target_frame_evidence(target_path: Path) -> tuple[dict[int, dict], dict[int, str]]:
    return parse_frame_dump(run(["readelf", "-W", "--debug-dump=frames", str(target_path)]))


def require_fde(fdes: dict[int, dict], cies: dict[int, str], start: int, end: int,
                expected_offset: str | None = None) -> dict:
    row = fdes.get(start)
    require(row is not None, f"missing FDE {start:#x}")
    require(row["end"] == end, f"wrong FDE extent {start:#x}..{row['end']:#x}, expected {end:#x}")
    if expected_offset is not None:
        require(row["offset"] == expected_offset, f"wrong FDE offset at {start:#x}")
    cie = cies.get(int(row["cie_pointer"], 16))
    require(cie is not None, f"missing CIE for {start:#x}")
    require("LSDA" not in row["block"] and "LSDA" not in cie,
            f"unexpected LSDA for {start:#x}")
    augmentation = re.search(r'Augmentation:\s+"([^"]*)"', cie)
    require(augmentation is not None and "L" not in augmentation.group(1),
            f"CIE requests LSDA for {start:#x}")
    return {
        "start": hex(start), "end": hex(end), "bytes": end - start,
        "fde_offset": row["offset"], "cie_offset": row["cie_pointer"],
        "cie_augmentation": augmentation.group(1), "lsda_absent": True,
    }


def candidate_fdes_from_path(path: Path, expected_sizes: set[int]) -> dict[int, dict]:
    fdes, cies = parse_frame_dump(run(["readelf", "-W", "--debug-dump=frames", str(path)]),
                                  allow_duplicate_start=True)
    result = {}
    for size in sorted(expected_sizes):
        matches = [row for row in fdes.values() if row["end"] - row["start"] == size]
        require(len(matches) == 1, f"expected one candidate FDE of {size} bytes, got {len(matches)}")
        row = matches[0]
        cie = cies[int(row["cie_pointer"], 16)]
        augmentation = re.search(r'Augmentation:\s+"([^"]*)"', cie)
        require(augmentation is not None, "candidate CIE augmentation missing")
        result[size] = {
            "start": hex(row["start"]), "end": hex(row["end"]), "bytes": size,
            "fde_offset": row["offset"], "cie_offset": row["cie_pointer"],
            "cie_augmentation": augmentation.group(1),
            "lsda_absent": "LSDA" not in row["block"] and "LSDA" not in cie and "L" not in augmentation.group(1),
        }
    return result


def object_functions(obj: bytes) -> list[dict]:
    elf = ELFFile(io.BytesIO(obj))
    functions: dict[tuple, dict] = {}
    for symtab in elf.iter_sections():
        if symtab["sh_type"] != "SHT_SYMTAB":
            continue
        for symbol in symtab.iter_symbols():
            if symbol["st_info"]["type"] != "STT_FUNC" or not symbol["st_size"]:
                continue
            if symbol["st_shndx"] in ("SHN_UNDEF", "SHN_ABS", "SHN_COMMON"):
                continue
            section = elf.get_section(symbol["st_shndx"])
            start = symbol["st_value"]
            size = symbol["st_size"]
            require(start >= section["sh_addr"] and start + size <= section["sh_addr"] + section["sh_size"],
                    f"function outside section: {symbol.name}")
            offset = start - section["sh_addr"]
            body = section.data()[offset:offset + size]
            key = (symbol["st_shndx"], start, size)
            row = functions.setdefault(key, {
                "names": [], "section_index": symbol["st_shndx"], "section": section.name,
                "value": start, "body": body, "relocations": [],
            })
            row["names"].append(symbol.name)
    for row in functions.values():
        section_index = elf.get_section_index(row["section"])
        for relsec in elf.iter_sections():
            if relsec["sh_type"] not in ("SHT_RELA", "SHT_REL") or relsec["sh_info"] != section_index:
                continue
            symbols = elf.get_section(relsec["sh_link"])
            for relocation in relsec.iter_relocations():
                if not row["value"] <= relocation["r_offset"] < row["value"] + len(row["body"]):
                    continue
                kind = relocation["r_info_type"]
                require(kind in RELOCATION_NAMES, f"unsupported relocation type {kind}")
                symbol = symbols.get_symbol(relocation["r_info_sym"])
                row["relocations"].append({
                    "offset": relocation["r_offset"] - row["value"], "width": 4,
                    "type": kind, "type_name": RELOCATION_NAMES[kind],
                    "symbol": symbol.name, "addend": relocation["r_addend"] if relocation.is_RELA() else None,
                })
        row["relocations"].sort(key=lambda r: (r["offset"], r["type"], r["symbol"]))
        row["names"].sort()
    return sorted(functions.values(), key=lambda r: (r["section"], r["value"], len(r["body"]), r["names"]))


def select_functions(functions: list[dict], linkage: str) -> dict[str, dict]:
    main = [f for f in functions if any("encode_vecdeque_element" in name for name in f["names"])]
    require(len(main) == 1, f"expected one main symbol, got {len(main)}")
    varint = [f for f in functions if len(f["body"]) == EXPECTED_VARINT_BYTES[linkage]
              and any("bincode_fork" in name and "varint_encode_u64" in name for name in f["names"])]
    require(len(varint) == 1, f"expected one {linkage} varint symbol, got {len(varint)}")
    array = [f for f in functions if len(f["body"]) == EXPECTED_HELPER_BYTES[linkage]
             and len(f["relocations"]) == 4
             and all("bincode_fork" in r["symbol"] and "varint_encode_u64" in r["symbol"]
                     for r in f["relocations"])]
    require(len(array) == 1, f"expected one {linkage} four-varint array helper, got {len(array)}")
    return {"main": main[0], "array": array[0], "varint": varint[0]}


def compile_all() -> tuple[dict, dict[str, bytes], dict[str, list[dict]]]:
    require(shutil.which("rustc") is not None, "rustc missing")
    version = run(["rustc", "+1.95.0", "--version"]).strip()
    require(version.startswith("rustc 1.95.0 "), f"wrong compiler: {version}")
    if WORK.exists():
        shutil.rmtree(WORK)
    builds = {}
    objects: dict[str, bytes] = {}
    selected: dict[str, list[dict]] = {}
    for build in ("build-a", "build-b"):
        directory = WORK / build
        directory.mkdir(parents=True)
        shutil.copyfile(PACKET / "bincode_fork.rs", directory / "bincode_fork.rs")
        run(["rustc", "+1.95.0", "--edition=2021", "--crate-type=rlib",
             "--crate-name=bincode_fork", "-C", "opt-level=3", "-C", "overflow-checks=yes",
             "-C", "embed-bitcode=yes", f"--remap-path-prefix={directory}=/i11388",
             "-o", "libbincode_fork.rlib", "bincode_fork.rs"], cwd=directory)
        build_row = {"rlib_sha256": sha((directory / "libbincode_fork.rlib").read_bytes()), "candidates": {}}
        for name, source, linkage, expected in CANDIDATES:
            source_text = (PACKET / source).read_bytes()
            (directory / "candidate.rs").write_bytes(source_text)
            relocation = "static" if linkage == "static" else "pic"
            run(["rustc", "+1.95.0", "--edition=2021", "--crate-type=rlib", "--emit=obj",
                 "--crate-name=vecdeque_candidate", "-C", "opt-level=3", "-C", "overflow-checks=yes",
                 "-C", f"relocation-model={relocation}", "--extern", "bincode_fork=libbincode_fork.rlib",
                 "-o", f"{name}.o", "candidate.rs"], cwd=directory)
            obj = (directory / f"{name}.o").read_bytes()
            objects[f"{build}/{name}"] = obj
            functions = select_functions(object_functions(obj), linkage)
            require(len(functions["main"]["body"]) == expected,
                    f"{name}: main extent {len(functions['main']['body'])} != {expected}")
            fdes = candidate_fdes_from_path(directory / f"{name}.o", {len(f["body"]) for f in functions.values()})
            for role, function in functions.items():
                fde = fdes[len(function["body"])]
                require(fde["bytes"] == len(function["body"]),
                        f"{name}/{role}: candidate FDE extent mismatch")
                require(fde["lsda_absent"], f"{name}/{role}: unexpected candidate LSDA")
            selected[f"{build}/{name}"] = [functions[role] for role in ("main", "array", "varint")]
            build_row["candidates"][name] = {
                "source": source, "source_sha256": sha(source_text), "linkage": linkage,
                "object_sha256": sha(obj),
                "functions": {
                    role: {
                        "bytes": len(function["body"]), "body_sha256": sha(function["body"]),
                        "symbols": function["names"], "relocations": function["relocations"],
                        "fde": fdes[len(function["body"])],
                    } for role, function in functions.items()
                },
            }
        builds[build] = build_row
    for name, _, _, _ in CANDIDATES:
        require(objects[f"build-a/{name}"] == objects[f"build-b/{name}"],
                f"non-deterministic object: {name}")
        require(builds["build-a"]["candidates"][name] == builds["build-b"]["candidates"][name],
                f"non-deterministic extraction: {name}")
    require(builds["build-a"]["rlib_sha256"] == builds["build-b"]["rlib_sha256"],
            "non-deterministic bincode rlib")
    return {"rustc": version, "builds": builds, "two_builds_byte_identical": True}, objects, selected


def relocation_mask(length: int, relocations: list[dict]) -> set[int]:
    mask: set[int] = set()
    for row in relocations:
        require(type(row["offset"]) is int and row.get("width") == 4 and row["type"] in RELOCATION_NAMES,
                "unsupported relocation mask")
        require(row.get("addend") == -4, "only four-byte PC-relative addend -4 fields may be masked")
        field = set(range(row["offset"], row["offset"] + 4))
        require(0 <= row["offset"] and row["offset"] + 4 <= length and not mask.intersection(field),
                "out-of-bounds or overlapping relocation mask")
        mask.update(field)
    require(len(mask) < length, "relocation mask covers entire body")
    return mask


def compare_same_length(candidate: bytes, target: bytes, relocations: list[dict]) -> dict:
    require(len(candidate) == len(target) and len(target) > 0, "unequal or empty comparison extent")
    mask = relocation_mask(len(target), relocations)
    differences = {i for i, pair in enumerate(zip(candidate, target)) if pair[0] != pair[1]}
    non_relocation = differences - mask
    return {
        "status": "same_extent", "target_bytes": len(target), "candidate_bytes": len(candidate),
        "raw_difference_count": len(differences), "raw_difference_offsets": sorted(differences),
        "non_relocation_difference_count": len(non_relocation),
        "non_relocation_difference_offsets": sorted(non_relocation),
        "relocation_masked_byte_count": len(mask), "raw_equal": not differences,
        "relocation_qualified": not non_relocation,
    }


def direct_call_destinations(body: bytes, start: int, sites: list[int]) -> list[int]:
    destinations = []
    for site in sites:
        require(0 <= site and site + 4 <= len(body), "direct-call site outside body")
        require(body[site - 1] == 0xE8, f"missing E8 opcode before relocation at {site:#x}")
        displacement = struct.unpack_from("<i", body, site)[0]
        destinations.append(start + site + 4 + displacement)
    return destinations


def validate_array_helper(candidate: bytes, target: bytes, relocations: list[dict]) -> tuple[dict, list[int]]:
    require(len(candidate) == len(target) == 151, "array helper extent mismatch")
    require([r["offset"] for r in relocations] == [0x22, 0x39, 0x50, 0x67],
            "array helper relocation offsets changed")
    require(all(r["type"] == 4 and r["type_name"] == "R_X86_64_PLT32" and
                "bincode_fork" in r["symbol"] and "varint_encode_u64" in r["symbol"]
                for r in relocations), "array helper relocation roles changed")
    destinations = direct_call_destinations(target, TARGET_FDES["array"][0], [r["offset"] for r in relocations])
    require(destinations == [TARGET_FDES["varint"][0]] * 4,
            f"array target calls wrong destinations: {[hex(x) for x in destinations]}")
    return compare_same_length(candidate, target, relocations), destinations


def disassembly(body: bytes, start: int, title: str, symbols: list[str] | None = None,
                relocations: list[dict] | None = None) -> str:
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    instructions = list(md.disasm(body, start))
    require(bool(instructions) and sum(i.size for i in instructions) == len(body), f"incomplete disassembly: {title}")
    lines = [f"## {title}"]
    if symbols:
        lines.extend(f"; symbol {name}" for name in symbols)
    relmap = {r["offset"]: r for r in relocations or []}
    for instruction in instructions:
        offset = instruction.address - start
        lines.append(f"{instruction.address:#010x}: {instruction.bytes.hex():<24} "
                     f"{instruction.mnemonic:<8} {instruction.op_str}".rstrip())
        if offset + 1 in relmap:
            row = relmap[offset + 1]
            lines.append(f"; relocation +{offset + 1:#x} {row['type_name']} {row['symbol']} addend={row['addend']}")
    return "\n".join(lines) + "\n"


def expect_rejection(label: str, function) -> dict:
    try:
        function()
    except (AssertionError, ValueError, struct.error):
        return {"control": label, "rejected": True}
    raise AssertionError(f"corruption control escaped: {label}")


EXPECTED_REPRODUCE_LOG_EXACT = ['python3 tools/reproduce.py', 'SHA-256 OK: artifacts/keys/pub_key.asc', 'SHA-256 OK: artifacts/node/115/hl-node', 'SHA-256 OK: artifacts/node/115/hl-node.asc', 'SHA-256 OK: artifacts/node/115/node_metadata.json', 'SHA-256 OK: artifacts/visor/captured/hl-visor', 'SHA-256 OK: artifacts/visor/captured/hl-visor.asc', 'Valid signature: artifacts/node/115/hl-node', 'Valid signature: artifacts/visor/captured/hl-visor', 'Pinned upstream binary, signature and public key match.', 'Reproduced hl-node-115 inventory.', 'Reproduced hl-visor inventory.']

def reproduce_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_REPRODUCE_LOG_EXACT else 'reproduce.log'

EXPECTED_REPLAY_WRITE_LOG_EXACT = ['{', '  "array_helper": {', '    "non_relocation_difference_count": 0,', '    "raw_difference_count": 12,', '    "relocation_qualified": true', '  },', '  "candidate_main_bytes": {', '    "direct_pic": 481,', '    "direct_static": 430,', '    "iterator_copied_pic": 610,', '    "opaque_temporary_static": 539,', '    "whole_element_copy_pic": 562', '  },', '  "corruption_controls_rejected": 6,', '  "main_comparison": "extent_mismatch for all candidates; no aligned-byte counts",', '  "mode": "write",', '  "new_matched_coverage_bytes": 0,', '  "target_main_bytes": 536,', '  "two_builds_byte_identical": true', '}']

def replay_write_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_REPLAY_WRITE_LOG_EXACT else 'replay-write.log'


def main() -> int:
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if reproduce_log_exact_mismatch(open(_exact_dir / 'reproduce.log').read().splitlines()):
        raise AssertionError('reproduce.log exact mismatch')
    if replay_write_log_exact_mismatch(open(_exact_dir / 'replay-write.log').read().splitlines()):
        raise AssertionError('replay-write.log exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="write deterministic evidence artifacts")
    args = parser.parse_args()
    target = TARGET_PATH.read_bytes()
    require(len(target) == TARGET_SIZE and sha(target) == TARGET_SHA256, "target identity mismatch")
    target_elf, read_va = target_reader(target)
    target_fdes_raw, target_cies = target_frame_evidence(TARGET_PATH)
    target_fdes = {role: require_fde(target_fdes_raw, target_cies, start, end, offset)
                   for role, (start, end, offset) in TARGET_FDES.items()}
    # Wrong bounds must be rejected rather than silently redefining a match window.
    controls = [expect_rejection("wrong target FDE bounds",
                lambda: require_fde(target_fdes_raw, target_cies, TARGET_FDES["main"][0],
                                    TARGET_FDES["main"][1] + 1, TARGET_FDES["main"][2]))]
    target_bodies = {role: read_va(start, end - start) for role, (start, end, _) in TARGET_FDES.items()}

    # Established overflow panic binding and source-location path, read statically.
    panic_relocations = []
    for section in target_elf.iter_sections():
        if section["sh_type"] != "SHT_RELA":
            continue
        for relocation in section.iter_relocations():
            if relocation["r_offset"] == 0x64DF520:
                panic_relocations.append({"type": relocation["r_info_type"], "addend": relocation["r_addend"]})
    require(panic_relocations == [{"type": 8, "addend": 0x1681DA0}], "overflow panic slot binding changed")
    overflow_path = b"z_forks/bincode-fork/src/enc/write.rs"
    require(target.count(overflow_path) >= 1, "overflow source path missing")

    toolchain, objects, selected = compile_all()
    candidate_rows = []
    body_records: dict[str, dict] = {}
    bodies = bytearray()
    candidate_asm = []
    static_array_comparison = None

    def add_body(key: str, body: bytes) -> None:
        offset = len(bodies)
        bodies.extend(body)
        body_records[key] = {"offset": offset, "length": len(body), "sha256": sha(body)}

    for role in ("main", "array", "varint"):
        add_body(f"target.{role}", target_bodies[role])
    for name, source, linkage, expected in CANDIDATES:
        functions = {f_role: f for f, f_role in zip(selected[f"build-a/{name}"], ("main", "array", "varint"))}
        main_body = functions["main"]["body"]
        require(len(main_body) != len(target_bodies["main"]), f"unexpected same-extent candidate: {name}")
        row = {
            "id": name, "source": source, "linkage": linkage,
            "target_start": hex(TARGET_FDES["main"][0]), "target_end": hex(TARGET_FDES["main"][1]),
            "target_bytes": 536, "candidate_bytes": len(main_body),
            "candidate_body_sha256": sha(main_body),
            "object_sha256": sha(objects[f"build-a/{name}"]),
            "comparison": {
                "status": "extent_mismatch", "raw_difference_count": None,
                "non_relocation_difference_count": None, "relocation_qualified": False,
                "aligned_byte_comparison": None,
            },
            "source_backed": name != "opaque_temporary_static",
            "diagnostic_only": name == "opaque_temporary_static",
        }
        candidate_rows.append(row)
        for role, function in functions.items():
            add_body(f"candidate.{name}.{role}", function["body"])
            candidate_asm.append(disassembly(function["body"], 0, f"{name}/{role}", function["names"], function["relocations"]))
        if name == "direct_static":
            comparison, destinations = validate_array_helper(functions["array"]["body"], target_bodies["array"],
                                                             functions["array"]["relocations"])
            static_array_comparison = {
                **comparison, "target_start": hex(TARGET_FDES["array"][0]),
                "target_end": hex(TARGET_FDES["array"][1]),
                "candidate_body_sha256": sha(functions["array"]["body"]),
                "target_body_sha256": sha(target_bodies["array"]),
                "relocations": functions["array"]["relocations"],
                "target_direct_call_destinations": [hex(x) for x in destinations],
                "already_established_elsewhere": True, "new_matched_coverage_bytes": 0,
            }
            require(comparison["relocation_qualified"] and comparison["non_relocation_difference_count"] == 0,
                    "static array helper differs outside relocation fields")
            # Controls prove that masks do not hide opcodes, bytes, lengths or destinations.
            nonrel = next(i for i in range(151) if i not in relocation_mask(151, functions["array"]["relocations"]))
            changed = bytearray(functions["array"]["body"])
            changed[nonrel] ^= 1
            controls.append(expect_rejection("non-relocation helper byte corruption",
                            lambda: _require_helper_equal(compare_same_length(bytes(changed), target_bodies["array"],
                                                                             functions["array"]["relocations"]))))
            changed = bytearray(functions["array"]["body"])
            changed[0x22 - 1] ^= 1
            controls.append(expect_rejection("call opcode outside relocation mask",
                            lambda: _require_helper_equal(compare_same_length(bytes(changed), target_bodies["array"],
                                                                             functions["array"]["relocations"]))))
            bad_relocations = [dict(r) for r in functions["array"]["relocations"]]
            bad_relocations[0]["symbol"] = "wrong_destination"
            controls.append(expect_rejection("wrong candidate relocation destination",
                            lambda: validate_array_helper(functions["array"]["body"], target_bodies["array"], bad_relocations)))
            changed_target = bytearray(target_bodies["array"])
            changed_target[0x22] ^= 1
            controls.append(expect_rejection("wrong target direct-call destination",
                            lambda: validate_array_helper(functions["array"]["body"], bytes(changed_target),
                                                         functions["array"]["relocations"])))
            controls.append(expect_rejection("wrong helper length",
                            lambda: compare_same_length(functions["array"]["body"][:-1], target_bodies["array"],
                                                        functions["array"]["relocations"])))

    require(static_array_comparison is not None, "missing static array comparison")
    # Focused main calls establish the same target roles independently of candidate extents.
    main_body = target_bodies["main"]
    main_calls = {
        "count_varint": {"site": hex(0x24E888C), "destination": hex(TARGET_FDES["varint"][0])},
        "first_array": {"site": hex(0x24E89BB), "destination": hex(TARGET_FDES["array"][0])},
        "second_array": {"site": hex(0x24E89D7), "destination": hex(TARGET_FDES["array"][0])},
    }
    for call in main_calls.values():
        site = int(call["site"], 16)
        offset = site - TARGET_FDES["main"][0] + 1
        actual = direct_call_destinations(main_body, TARGET_FDES["main"][0], [offset])[0]
        require(actual == int(call["destination"], 16), f"main call destination changed at {site:#x}")

    target_asm = "\n".join(disassembly(target_bodies[role], TARGET_FDES[role][0],
                                      f"target/{role} {TARGET_FDES[role][0]:#x}..{TARGET_FDES[role][1]:#x}")
                           for role in ("main", "array", "varint"))
    results = {
        "schema_version": 1,
        "task": "RE-001 / #11388 bounded VecDeque SizeWriter encoder investigation",
        "target": {"path": "artifacts/node/115/hl-node", "sha256": TARGET_SHA256, "bytes": TARGET_SIZE,
                   "fdes": target_fdes, "body_sha256": {r: sha(b) for r, b in target_bodies.items()},
                   "main_direct_calls": main_calls,
                   "overflow": {"source_path": overflow_path.decode(), "line": 78, "column": 9,
                                "panic_slot": "0x64df520", "panic_destination": "0x1681da0",
                                "relocation_type": "R_X86_64_RELATIVE"}},
        "toolchain": {"rustc": toolchain["rustc"], "capstone": capstone.__version__,
                      "pyelftools": ELFTOOLS_VERSION, "edition": 2021,
                      "library_flags": ["opt-level=3", "overflow-checks=yes", "embed-bitcode=yes",
                                        "remap-path-prefix=<build-directory>=/i11388"],
                      "candidate_flags": ["opt-level=3", "overflow-checks=yes", "relocation-model=static|pic"],
                      "cargo_used": False, "network_used": False},
        "reproducibility": {"two_builds_byte_identical": toolchain["two_builds_byte_identical"],
                            "builds": toolchain["builds"]},
        "candidates": candidate_rows,
        "array_helper": static_array_comparison,
        "varint_helper": {
            "target_bytes": 155, "target_body_sha256": sha(target_bodies["varint"]),
            "candidate_static_bytes": 135, "candidate_pic_bytes": 138,
            "comparison": "extent_mismatch", "identity_claimed": False,
            "note": "RE-005 separately establishes the existing target primitive match; this packet does not.",
        },
        "retained_prior_exploration": [
            {"form": "static direct field references", "bytes": 430,
             "body_sha256": "61235f43064b58178e2c436f191d9a9130575471b2ecc28e90f1cb20343d182b"},
            {"form": "static let first/second", "bytes": 430,
             "body_sha256": "c61c2be25f219a446448e97b91d6e19778cdad9a2584bb5ecbf47cad9d8f10c5"},
            {"form": "ThinLTO direct field references", "bytes": 433,
             "note": "did not produce target copies; retained negative, not a match"},
        ],
        "corruption_controls": controls,
        "bodies_file": "bodies.bin", "bodies_sha256": sha(bytes(bodies)), "bodies": body_records,
        "new_matched_coverage_bytes": 0, "byte_window_registration": False, "full_scope_gate_claim": False,
        "target_executed": False, "captured_code_executed": False,
        "closest_source_backed_question": (
            "Which private element/limb type or private encoding implementation materializes both "
            "32-byte values before calling the four-varint helper, given that upstream derive forwards "
            "references and upstream ruint encodes a little-endian byte slice?"
        ),
    }
    generated = {
        "results.json": json_bytes(results), "bodies.bin": bytes(bodies),
        "target.asm": target_asm.encode(), "candidate.asm": ("\n".join(candidate_asm)).encode(),
    }
    if args.write:
        for name, data in generated.items():
            (PACKET / name).write_bytes(data)
    else:
        for name, data in generated.items():
            retained = (PACKET / name).read_bytes()
            require(retained == data, f"retained {name} differs from fresh replay")
    summary = {
        "target_main_bytes": 536,
        "candidate_main_bytes": {row["id"]: row["candidate_bytes"] for row in candidate_rows},
        "main_comparison": "extent_mismatch for all candidates; no aligned-byte counts",
        "array_helper": {key: static_array_comparison[key] for key in
                         ("raw_difference_count", "non_relocation_difference_count", "relocation_qualified")},
        "two_builds_byte_identical": True, "corruption_controls_rejected": len(controls),
        "new_matched_coverage_bytes": 0, "mode": "write" if args.write else "replay",
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _require_helper_equal(comparison: dict) -> None:
    require(comparison["relocation_qualified"] and comparison["non_relocation_difference_count"] == 0,
            "helper corruption changed non-relocation comparison")


if __name__ == "__main__":
    raise SystemExit(main())
