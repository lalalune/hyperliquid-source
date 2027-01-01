#!/usr/bin/env python3
"""Build and compare the node #115 frame-pointer control without executing either binary."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import fde_extents

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
TARGET_START = 0x14C5850
TARGET_END = 0x14C5865
BASE_COMMIT = "e66f5aacf687d343f684ca6aea66af015350463c"
RUSTC_VERSION = "rustc 1.95.0 (59807616e 2026-04-14)"
CAUSE = re.compile(r"_ZN4core5error5Error5cause17h[0-9a-f]+E")
OWN_OBJECT = re.compile(r"frame_standalone\.frame_standalone\.[0-9a-f]+-cgu\.\d+\.rcgu\.o")
NO_HEX = "488d4f0431c0833f0a480f44c1488d1500000000c3"
YES_HEX = "554889e5488d4f0431c0833f0a480f44c1488d15000000005dc3"
TARGET_HEX = "488d4f0431c0833f0a480f44c1488d157c36f304c3"
COMMON_ARGS = [
    "--crate-name", "frame_standalone",
    "--edition", "2021",
    "--target", "x86_64-unknown-linux-gnu",
    "-C", "opt-level=3",
    "-C", "overflow-checks=yes",
    "-C", "lto=thin",
    "-C", "codegen-units=16",
    "-C", "save-temps",
]


def digest(data):
    return sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def public_relocation(row, symtab, elf):
    reference = symtab.get_symbol(row["r_info_sym"])
    if reference.name:
        symbol = reference.name
    elif isinstance(reference["st_shndx"], int):
        symbol = elf.get_section(reference["st_shndx"]).name
    else:
        symbol = str(reference["st_shndx"])
    return {
        "offset": row["r_offset"],
        "width": 4,
        "kind": row["r_info_type"],
        "addend": row["r_addend"],
        "symbol": symbol,
    }


def extract_cause(object_path):
    """Select the ProbeError cause by its discriminant check, not by a symbol hash."""
    raw = object_path.read_bytes()
    elf = ELFFile(__import__("io").BytesIO(raw))
    symtab = elf.get_section_by_name(".symtab")
    require(symtab is not None, "missing compiler symbol table")
    causes = []
    for symbol in symtab.iter_symbols():
        if not CAUSE.fullmatch(symbol.name) or not isinstance(symbol["st_shndx"], int):
            continue
        section_index = symbol["st_shndx"]
        section = elf.get_section(section_index)
        code = section.data()
        require(symbol["st_info"]["type"] == "STT_FUNC" and symbol["st_value"] == 0,
                "cause is not a complete section function")
        require(symbol["st_size"] == len(code) and section["sh_flags"] & 4,
                "cause extent is not executable and exact")
        causes.append((symbol.name, section_index, code))
    if not causes:
        return None
    selected = [row for row in causes if b"\x83\x3f\x0a" in row[2]]
    require(len(causes) == 2 and len(selected) == 1,
            "expected one default-none cause and one ProbeError cause")
    name, section_index, code = selected[0]
    relocations = []
    for rela in elf.iter_sections():
        if rela["sh_type"] == "SHT_RELA" and rela["sh_info"] == section_index:
            relocations.extend(public_relocation(row, symtab, elf) for row in rela.iter_relocations())
    require(len(relocations) == 1, "cause must have one compiler relocation")
    relocation = relocations[0]
    require(relocation["kind"] == 2 and relocation["addend"] == -4,
            "cause relocation is not PC32/-4")
    offset = relocation["offset"]
    require(offset >= 3 and code[offset - 3:offset] == b"\x48\x8d\x15" and
            code[offset:offset + 4] == bytes(4),
            "unexpected cause RIP-relative field or placed relocation")
    return {
        "object": object_path.name,
        "object_sha256": digest(raw),
        "symbol": name,
        "code": code,
        "relocations": relocations,
    }


def build(mode, output):
    output.mkdir(parents=True)
    args = ["rustc", "+1.95.0", *COMMON_ARGS,
            "-C", f"force-frame-pointers={mode}",
            "--out-dir", str(output), "probe.rs"]
    subprocess.run(args, cwd=PACKET, check=True, capture_output=True)
    objects = [path for path in sorted(output.iterdir()) if OWN_OBJECT.fullmatch(path.name)]
    require(objects, "no standalone codegen objects retained")
    own_causes = [row for path in objects if (row := extract_cause(path)) is not None]
    require(len(own_causes) == 1, "probe cause is not unique across codegen objects")
    row = own_causes[0]
    row["code_hex"] = row.pop("code").hex()
    row["force_frame_pointers"] = mode
    row["rustc_arguments"] = [
        "rustc", "+1.95.0", *COMMON_ARGS,
        "-C", f"force-frame-pointers={mode}",
        "--out-dir", f"<temporary>/{output.name}", "probe.rs",
    ]
    return row


def target_observation(image):
    require(len(image) == TARGET_SIZE and digest(image) == TARGET_SHA256,
            "node #115 identity mismatch")
    elf = ELFFile(__import__("io").BytesIO(image))
    text = elf.get_section_by_name(".text")
    offset = text["sh_offset"] + TARGET_START - text["sh_addr"]
    body = image[offset:offset + TARGET_END - TARGET_START]
    require(body.hex() == TARGET_HEX, "target cause bytes differ")
    frames = [row for row in fde_extents(image)[1]
              if row["section"] == ".text" and row["start"] == TARGET_START]
    require(len(frames) == 1 and frames[0]["end"] == TARGET_END,
            "target FDE does not bound the 21-byte cause")
    destination = TARGET_START + 20 + struct.unpack_from("<i", body, 16)[0]
    require(destination == 0x63F8EE0, "target child descriptor destination differs")
    return {
        "va_start": TARGET_START,
        "va_end": TARGET_END,
        "file_offset": offset,
        "bytes": len(body),
        "body_sha256": digest(body),
        "body_hex": body.hex(),
        "fde_start": frames[0]["start"],
        "fde_end": frames[0]["end"],
        "pc32_offset": 16,
        "pc32_destination": destination,
    }


def analyze(work):
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    verbose = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True).strip()
    require(version == RUSTC_VERSION and platform.machine() == "x86_64",
            "Linux x86-64 rustc 1.95.0 is required")
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    target = target_observation(image)
    target_body = bytes.fromhex(TARGET_HEX)
    trials = {}
    for mode, expected in (("no", NO_HEX), ("yes", YES_HEX)):
        first = build(mode, work / f"{mode}-1")
        second = build(mode, work / f"{mode}-2")
        require(first["code_hex"] == expected and second["code_hex"] == expected,
                f"unexpected {mode} compiler output")
        identity_keys = ("object", "object_sha256", "symbol", "code_hex",
                         "relocations", "force_frame_pointers")
        first_identity = {key: first[key] for key in identity_keys}
        second_identity = {key: second[key] for key in identity_keys}
        require(first_identity == second_identity, f"{mode} build is not deterministic")
        code = bytes.fromhex(first["code_hex"])
        row = {"builds": [first, second], "deterministic": True}
        if mode == "no":
            score = compare(code, target_body, first["relocations"])
            require(score["raw_equal_bytes"] == 17 and score["relocation_qualified"],
                    "frame-pointers=no no longer matches the target")
            row["comparison"] = score
        else:
            require(len(code) == 26 and len(target_body) == 21,
                    "forced-frame extent control changed")
            row["comparison"] = {
                "status": "unmatched-extent",
                "source_bytes": len(code),
                "target_bytes": len(target_body),
                "raw_equal": False,
                "relocation_qualified": False,
                "aligned_byte_comparison": None,
            }
        trials[mode] = row

    no = trials["no"]["builds"][0]
    no_code = bytes.fromhex(no["code_hex"])
    corrupted = bytearray(no_code)
    corrupted[8] ^= 1
    corruption_score = compare(bytes(corrupted), target_body, no["relocations"])
    require(not corruption_score["relocation_qualified"] and
            corruption_score["non_relocation_difference_offsets"] == [8],
            "non-relocation corruption escaped the comparator")
    masked = bytearray(no_code)
    masked[16:20] = b"\x11\x22\x33\x44"
    masked_score = compare(bytes(masked), target_body, no["relocations"])
    require(masked_score["relocation_qualified"] and masked_score["raw_equal_bytes"] == 17,
            "relocation mask is not bounded to the recorded field")
    result = {
        "schema": "re002-node115-frame-pointer-control/v1",
        "analysis_base_commit": BASE_COMMIT,
        "target": {
            "path": "artifacts/node/115/hl-node",
            "sha256": TARGET_SHA256,
            "size": TARGET_SIZE,
            **target_observation(image),
        },
        "compiler": {
            "version": version,
            "verbose": verbose,
            "platform": "Linux x86-64",
        },
        "source": {
            "path": "probe.rs",
            "sha256": digest((PACKET / "probe.rs").read_bytes()),
            "license": "MIT",
            "dependencies": "published rustc 1.95.0 sysroot only; no Cargo packages",
            "common_arguments": COMMON_ARGS,
            "changed_argument": "-C force-frame-pointers=no|yes",
        },
        "trials": trials,
        "controls": {
            "non_relocation_corruption": corruption_score,
            "relocation_mask": masked_score,
            "forced_yes_extent_rejected": True,
        },
        "finding": {
            "observed": "The no build is relocation-qualified equal to 0x14c5850..0x14c5865; yes adds push rbp/mov rbp,rsp and pop rbp, producing 26 rather than 21 bytes.",
            "inferred": "force-frame-pointers=no is required for this target-matched Rust compilation under the otherwise identical recipe.",
            "unknowns": [
                "Original build records and every other Rust crate invocation remain unobserved.",
                "Per-crate overrides and functions whose code is insensitive to this flag are not measured.",
                "The probe establishes the compiler setting, not original first-party source or a new coverage window.",
            ],
        },
    }
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=PACKET / "records.json")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="node115-frame-control-", dir=ROOT / "work") as temporary:
        result = analyze(Path(temporary))
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print("target authenticated:", TARGET_SHA256)
    print("force-frame-pointers=no: 17/17 fixed bytes, one PC32 field, relocation-qualified")
    print("force-frame-pointers=yes: 26-byte source versus 21-byte target FDE, rejected")
    print("determinism: two fresh builds per setting, selected complete objects identical")
    print("corruption: discriminant change rejected; four-byte PC32 mask control passed")
    print("records:", args.output)


if __name__ == "__main__":
    main()
