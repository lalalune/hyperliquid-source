#!/usr/bin/env python3
"""Census direct Node #115 dword stores at gossip cache-like offsets."""
from __future__ import annotations

import argparse
import bisect
import csv
import hashlib
import json
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DISPS = (0x80, 0x84, 0x88)
STACK_BASES = {"rsp", "rbp"}

sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402
from capstone import Cs, CS_ARCH_X86, CS_MODE_64  # noqa: E402
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG  # noqa: E402

OBJDUMP_LINE = re.compile(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)([a-z][a-z0-9.]*)\s*(.*?)\s*$", re.I)
STORE_OP = re.compile(
    r"^DWORD PTR \[(?P<base>[a-z][a-z0-9]*)\+0x(?P<disp>80|84|88)\],\s*"
    r"(?P<value>[a-z][a-z0-9]*|0x[0-9a-f]+)$",
    re.I,
)


def require(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_image() -> tuple[bytes, list[dict], dict]:
    data = TARGET.read_bytes()
    require(sha(data) == TARGET_SHA256, "wrong node #115 artifact digest")
    secs = sections(data)
    text = next((s for s in secs if s["name"] == ".text"), None)
    require(text is not None and text["type"] != 8, "missing file-backed .text")
    return data, secs, text


def fde_rows(data: bytes, secs: list[dict]) -> list[tuple[int, int, str]]:
    _, frames = eh_frame_records(data, secs)
    text = next(s for s in secs if s["name"] == ".text")
    rows = []
    for frame in frames:
        start, end = frame["start"], frame["end"]
        if start < end:
            body_sha = ""
            if text["address"] <= start and end <= text["address"] + text["size"]:
                offset = text["offset"] + start - text["address"]
                body_sha = sha(data[offset:offset + end - start])
            rows.append((start, end, body_sha))
    return sorted(rows)


def read_va(data: bytes, secs: list[dict], address: int, size: int) -> bytes:
    matches = [s for s in secs if s["type"] != 8 and s["address"] <= address
               and address + size <= s["address"] + s["size"]]
    require(len(matches) == 1, f"ambiguous ELF VA {address:#x}")
    section = matches[0]
    offset = section["offset"] + address - section["address"]
    return data[offset:offset + size]


def disassemble_text() -> tuple[list[dict], list[str], str]:
    objdump = shutil.which("objdump")
    require(objdump is not None, "GNU-compatible objdump not found")
    version = subprocess.check_output([objdump, "--version"], text=True).splitlines()[0]
    hits: list[dict] = []
    raw_lines: list[str] = []
    with subprocess.Popen(
        [objdump, "-d", "-M", "intel", "--insn-width=16", "--section=.text", str(TARGET)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ) as proc:
        assert proc.stdout is not None
        for line in proc.stdout:
            match = OBJDUMP_LINE.match(line)
            if not match or match[3].lower() != "mov":
                continue
            operands = STORE_OP.match(match[4].upper())
            if not operands:
                continue
            base = operands["base"].lower()
            if base in STACK_BASES:
                continue
            address = int(match[1], 16)
            raw = bytes.fromhex(match[2])
            hits.append({
                "va": address,
                "bytes": raw.hex(),
                "base": base,
                "displacement": int(operands["disp"], 16),
                "source": operands["value"].lower(),
                "objdump": line.strip(),
            })
            raw_lines.append(line.strip())
        stderr = proc.stderr.read() if proc.stderr is not None else ""
        return_code = proc.wait()
        require(return_code == 0, f"objdump failed ({return_code}): {stderr[-1000:]}")
    return hits, raw_lines, version


def collect() -> tuple[dict, list[str]]:
    data, secs, text = load_image()
    frames = fde_rows(data, secs)
    starts = [row[0] for row in frames]
    hits, raw_lines, _ = disassemble_text()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    by_group: dict[tuple[int, int, str], list[dict]] = defaultdict(list)
    for hit in hits:
        address = hit["va"]
        require(text["address"] <= address < text["address"] + text["size"], "store outside .text")
        at = bisect.bisect_right(starts, address) - 1
        require(at >= 0 and address < frames[at][1], f"candidate not in indexed FDE: {address:#x}")
        start, end, body_hash = frames[at]
        raw = bytes.fromhex(hit["bytes"])
        require(read_va(data, secs, address, len(raw)) == raw, f"objdump bytes differ at {address:#x}")
        decoded = next(md.disasm(raw, address, count=1), None)
        require(decoded is not None and decoded.address == address and decoded.size == len(raw),
                f"Capstone instruction boundary mismatch at {address:#x}")
        require(decoded.mnemonic == "mov" and decoded.operands[0].type == X86_OP_MEM
                and decoded.operands[0].size == 4, f"not a dword store at {address:#x}")
        mem = decoded.operands[0].mem
        require(decoded.reg_name(mem.base) == hit["base"] and mem.disp == hit["displacement"],
                f"operand disagreement at {address:#x}")
        require(decoded.operands[1].type in (X86_OP_REG, X86_OP_IMM),
                f"unsupported store source at {address:#x}")
        hit.update({"fde_start": start, "fde_end": end, "fde_sha256": body_hash})
        by_group[(start, end, hit["base"])].append(hit)

    groups = []
    for (start, end, base), sites in sorted(by_group.items()):
        offsets = sorted({site["displacement"] for site in sites})
        groups.append({"fde_start": start, "fde_end": end, "fde_sha256": sites[0]["fde_sha256"],
                       "base": base, "displacements": offsets,
                       "sites": [site["va"] for site in sites]})
    triple_groups = [g for g in groups if set(g["displacements"]) == set(DISPS)]
    return {
        "schema_version": 1,
        "target_sha256": TARGET_SHA256,
        "coordinate_system": "original ELF virtual addresses before load bias",
        "method": {
            "scanner": "GNU-compatible objdump, full .text disassembly",
            "instruction_filter": "mov DWORD PTR [base+0x80|0x84|0x88], register|immediate",
            "excluded_bases": sorted(STACK_BASES),
            "instruction_decode_crosscheck": "each candidate decoded at its full-image VA",
            "section": {"name": ".text", "va": text["address"], "size_bytes": text["size"]},
            "fde_count": len(frames),
        },
        "metrics": {
            "direct_store_instructions": len(hits),
            "distinct_fdes": len({(g["fde_start"], g["fde_end"]) for g in groups}),
            "fde_base_groups": len(groups),
            "same_base_groups_writing_all_three_offsets": len(triple_groups),
        },
        "sites": hits,
        "groups": groups,
        "triple_groups": triple_groups,
        "limitations": [
            "This is an instruction-form census, not a complete memory-write or alias analysis.",
            "It does not cover bulk copies, calls, indirect writes, register-base aliases, or non-dword stores.",
            "An FDE is an unwind extent, not proof of a source-function boundary.",
            "A matching displacement does not establish receiver identity or runtime reachability.",
        ],
    }, raw_lines


def canonical(value: object) -> str:
    return json.dumps(value, indent=2, sort_keys=True) + "\n"


def write_outputs(records: dict, raw_lines: list[str]) -> None:
    (PACKET / "records.json").write_text(canonical(records))
    with (PACKET / "sites.tsv").open("w", newline="") as stream:
        writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
        writer.writerow(("va", "fde_start", "fde_end", "base", "displacement", "source", "bytes", "fde_sha256"))
        for site in records["sites"]:
            writer.writerow(tuple(site[k] if isinstance(site[k], str) else f"0x{site[k]:x}"
                                  for k in ("va", "fde_start", "fde_end", "base", "displacement", "source", "bytes", "fde_sha256")))
    with (PACKET / "groups.tsv").open("w", newline="") as stream:
        writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
        writer.writerow(("fde_start", "fde_end", "fde_sha256", "base", "displacements", "site_count", "sites"))
        for group in records["groups"]:
            writer.writerow((f"0x{group['fde_start']:x}", f"0x{group['fde_end']:x}", group["fde_sha256"],
                             group["base"], ",".join(f"0x{x:x}" for x in group["displacements"]),
                             len(group["sites"]), ",".join(f"0x{x:x}" for x in group["sites"])))
    (PACKET / "objdump-candidates.txt").write_text("\n".join(raw_lines) + "\n")


def verify_records(actual: dict, expected: dict) -> None:
    require(actual == expected, "regenerated record differs from retained records")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="write deterministic evidence outputs")
    args = parser.parse_args()
    actual, raw_lines = collect()
    if args.write:
        write_outputs(actual, raw_lines)
    else:
        expected = json.loads((PACKET / "records.json").read_text())
        verify_records(actual, expected)
    print(canonical(actual["metrics"]).strip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
