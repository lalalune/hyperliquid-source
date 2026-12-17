"""RE-012 #3911: Static #115 verification of greeting codec & block_in_place
structure across 0x2ce1590, 0x4e49fc0, 0x58619b0, 0x2700cc0, and 0x2700010.

Read-only static analysis of Linux x86-64 node #115
(a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

FDE_BOUNDS = {
    "TcpGreeting::decode": (0x2CE1590, 0x2CE172E, 414),
    "maybe_block_in_place": (0x4E49FC0, 0x4E4A1D6, 534),
    "tcp_rejection_encode": (0x58619B0, 0x5861B2F, 383),
    "tcp_shared_encode": (0x2700CC0, 0x2701045, 901),
    "tcp_greeting_decode": (0x2700010, 0x27005D1, 1473),
    "tokio_block_in_place_check_shared": (0x24531C0, 0x24533BE, 510),
    "tokio_block_in_place_check_reject": (0x5A9CF60, 0x5A9D3F1, 1169),
}

# Verified exact instruction spans in hl-node #115:
# - 0x2ce15ef / 0x2ce1662: two distinct calls to u32::decode (0x2cd79c0)
# - 0x58619e0: call 0x4e49fc0 (out-of-line maybe_block_in_place)
# - 0x58619e5: mov r12b, 1 (Result drop flag after maybe_block_in_place)
# - 0x5861a87: mov esi, 0x10; mov rdi, rax; xor edx, edx (16-byte Box drop in EncodeError)
# - 0x5861a99: xor r12d, r12d (clear drop flag before EncodeError::drop)
# - 0x4e49fd2: test edx, edx; je 0x4e4a04b (blocking flag check -> direct encode_to_vec_sized)
# - 0x4e49ff1: call 0x5a9cf60 (tokio runtime check with base/src/u.rs:531:9 Location)
# - 0x2700d05: call 0x24531c0 (inlined tokio runtime check in shared encode)
EXACT_SPANS = {
    "greeting_decode_call1_u32": (0x2CE15EF, b"\xe8" + struct.pack("<i", 0x2CD79C0 - (0x2CE15EF + 5))),
    "greeting_decode_call2_u32": (0x2CE1662, b"\xe8" + struct.pack("<i", 0x2CD79C0 - (0x2CE1662 + 5))),
    "reject_encode_call_helper": (0x58619E0, b"\xe8" + struct.pack("<i", 0x4E49FC0 - (0x58619E0 + 5))),
    "reject_encode_drop_flag_set": (0x58619E5, bytes.fromhex("41b401")),
    "reject_encode_box16_drop_arm": (0x5861A87, bytes.fromhex("be100000004889c731d2")),
    "reject_encode_drop_flag_clear": (0x5861A99, bytes.fromhex("4531e4")),
    "helper_blocking_branch": (0x4E49FD2, bytes.fromhex("85d27475")),
    "helper_call_tokio_check": (0x4E49FF1, b"\xe8" + struct.pack("<i", 0x5A9CF60 - (0x4E49FF1 + 5))),
    "shared_encode_call_tokio_check": (0x2700D05, b"\xe8" + struct.pack("<i", 0x24531C0 - (0x2700D05 + 5))),
}

# Location records (len, line, col) at 0x649db00 (helper) and 0x64375a8 (shared encode)
# both point to "base/src/u.rs" (13 bytes), line 531, col 9.
LOCATION_RECORDS = {
    0x649DB00: ("base/src/u.rs", 531, 9),
    0x64375A8: ("base/src/u.rs", 531, 9),
}


def load_pt_load(elf: bytes) -> list[tuple[int, int, int]]:
    e_phoff = struct.unpack_from("<Q", elf, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 54)
    segs = []
    for i in range(e_phnum):
        p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _align = struct.unpack_from(
            "<IIQQQQQQ", elf, e_phoff + i * e_phentsize
        )
        if p_type == 1:
            segs.append((p_vaddr, p_vaddr + p_filesz, p_offset))
    return segs


def read_va(elf: bytes, segs: list[tuple[int, int, int]], va: int, size: int) -> bytes:
    for start, end, off in segs:
        if start <= va and va + size <= end:
            pos = off + (va - start)
            return elf[pos : pos + size]
    raise ValueError(f"VA {va:#x}..{va + size:#x} outside PT_LOAD")


def verify(repo_root: Path, *, elf_override: bytes | None = None) -> dict:
    elf_path = repo_root / "artifacts/node/115/hl-node"
    elf = elf_override if elf_override is not None else elf_path.read_bytes()
    digest = hashlib.sha256(elf).hexdigest()
    if digest != TARGET_SHA256:
        raise ValueError(f"Target SHA-256 mismatch: got {digest}, want {TARGET_SHA256}")

    segs = load_pt_load(elf)

    # Verify all exact instruction spans
    verified_spans = {}
    for name, (va, expected) in EXACT_SPANS.items():
        actual = read_va(elf, segs, va, len(expected))
        if actual != expected:
            raise ValueError(
                f"Span mismatch for {name} at {va:#x}: got {actual.hex()}, want {expected.hex()}"
            )
        verified_spans[name] = {"va": hex(va), "hex": actual.hex()}

    # Verify Location metadata tuples (length=13, line=531, col=9)
    verified_locations = {}
    for va, (path_str, line, col) in LOCATION_RECORDS.items():
        raw = read_va(elf, segs, va, 24)
        _ptr, length, got_line, got_col = struct.unpack("<QQII", raw)
        if (length, got_line, got_col) != (len(path_str), line, col):
            raise ValueError(
                f"Location mismatch at {va:#x}: got {(length, got_line, got_col)}, want {(len(path_str), line, col)}"
            )
        verified_locations[hex(va)] = {"path_len": length, "line": got_line, "col": got_col}

    # Verify FDE bounds if work/index/node-115-fde.tsv is present
    fde_tsv = repo_root / "work/index/node-115-fde.tsv"
    fde_checked = {}
    if fde_tsv.exists():
        fde_map = {}
        for row in fde_tsv.read_text().splitlines():
            parts = row.split("\t")
            if len(parts) >= 3 and parts[0].startswith("0x"):
                fde_map[int(parts[0], 16)] = (int(parts[1], 16), int(parts[2]))
        for name, (start, end, size) in FDE_BOUNDS.items():
            if fde_map.get(start) != (end, size):
                raise ValueError(
                    f"FDE mismatch for {name} ({start:#x}): got {fde_map.get(start)}, want {(end, size)}"
                )
            fde_checked[name] = {"start": hex(start), "end": hex(end), "size": size}

    return {
        "target_sha256": digest,
        "spans": verified_spans,
        "locations": verified_locations,
        "fde_checked": fde_checked,
    }


def main() -> int:
    repo_root = Path(__file__).resolve().parents[3]
    report = verify(repo_root)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
