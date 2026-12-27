#!/usr/bin/env python3
"""Static #115 tagged-key deque searches and two upper .text call sites."""
import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import struct
import subprocess

EXPECTED_OFFLINE_LOG_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14) release ThinLTO overflow checks, tikv-jemallocator 0.6.0', '0x45511c0 771 raw-equal bytes, tagged key, 48-byte row', '0x455bfa0 743 raw-equal bytes, tagged key, 56-byte row', '0x57fc380 743 raw-equal bytes, tagged key, 56-byte row', '0x4558710 761 raw-equal bytes, tagged key, 72-byte row', '0x4209ac2 calls 0x455bfa0', '0x4dd85e5 calls 0x57fc380', 'test_exact_fdes_and_dependency_shard (tests.test_foundation_b_tagged_search_115.TaggedSearch.test_exact_fdes_and_dependency_shard) ... ok', 'test_redirect_to_identical_body_is_rejected (tests.test_foundation_b_tagged_search_115.TaggedSearch.test_redirect_to_identical_body_is_rejected) ... ok', 'test_reject_byte_and_extent_changes (tests.test_foundation_b_tagged_search_115.TaggedSearch.test_reject_byte_and_extent_changes) ... ok', '', '----------------------------------------------------------------------', 'Ran 3 tests', '', 'OK']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SPEC = spec_from_file_location("ring_proof", HERE.parent / "RE-001-i3906-b-ring-search/verify.py")
ring = module_from_spec(SPEC)
SPEC.loader.exec_module(ring)

# Each group is one emitted alloc symbol. Only the 56-byte group has two copies.
GROUPS = [(48, 771, [0x45511C0]), (56, 743, [0x455BFA0, 0x57FC380]), (72, 761, [0x4558710])]
CALLERS = [(0x4209A50, 0x4209AC2, 0x455BFA0), (0x4DD8450, 0x4DD85E5, 0x57FC380)]


def rebuild():
    ring.require(subprocess.check_output(["rustc", "-V"], text=True).strip() == ring.COMPILER,
                 "unexpected rustc")
    out = ROOT / "work/foundation-b-tagged-search"
    subprocess.run(["cargo", "build", "--release", "--offline", "--locked",
                    "--target-dir", out], cwd=HERE, check=True)
    binary = out / "release/foundation_tagged"
    data = binary.read_bytes()
    bodies = {}
    for line in subprocess.check_output(["nm", "-S", "-C", binary], text=True).splitlines():
        if line.endswith("alloc::collections::vec_deque::VecDeque<T,A>::binary_search_by"):
            va, size, kind, _ = line.split(maxsplit=3)
            n = int(size, 16)
            ring.require(kind in ("t", "T") and n not in bodies, "ambiguous symbol")
            bodies[n] = ring.text_at(data, int(va, 16), n)
    ring.require(set(bodies) == {n for _, n, _ in GROUPS}, "wrong built extents")
    return b"".join(bodies[n] for _, n, _ in GROUPS)


def call_destination(insn, pc):
    opcode, displacement = struct.unpack("<Bi", insn)
    ring.require(opcode == 0xE8, "expected direct call")
    return pc + 5 + displacement


def compare(image, fdes, compiled):
    rows, calls = [], []
    offset = 0
    for stride, size, starts in GROUPS:
        symbol = compiled[offset:offset + size]
        for start in starts:
            fde = fdes[start]
            ring.require(fde["start"] == start and fde["end"] == start + size
                         and fde["lsda"] is None, "FDE drift")
            target = ring.text_at(image, start, size)
            ring.require(target == symbol, f"raw mismatch at {start:#x}")
            rows.append(dict(start=hex(start), end=hex(start + size), fde=hex(fde["fde"]),
                             offset=offset, size=size, raw_equal_bytes=size,
                             layout=f"tagged key, {stride}-byte row",
                             target_sha256=ring.digest(target), compiled_sha256=ring.digest(symbol),
                             instructions=ring.check_leaf(symbol), external_references=[],
                             relocations=[]))
        offset += size
    ring.require(len(compiled) == offset, "wrong stream size")
    for caller, pc, dest in CALLERS:
        ring.require(caller <= pc and pc + 5 <= fdes[caller]["end"], "caller extent")
        actual = call_destination(ring.text_at(image, pc, 5), pc)
        ring.require(actual == dest, "redirected call")
        calls.append(dict(caller=hex(caller), pc=hex(pc), destination=hex(actual)))
    return dict(target_sha256=ring.SHA, component="foundation", dependency="rust-alloc",
                compiler=ring.COMPILER, records=rows, incoming_calls=calls, identity=False)


def replay(compiled):
    image = ring.TARGET.read_bytes()
    ring.require(len(image) == 105896032 and ring.digest(image) == ring.SHA, "wrong node")
    fdes = {f["start"]: f for f in ring.eh_frame_records(image)[1] if f["start"] >= 0x4000000}
    return compare(image, fdes, compiled)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    saved = bytes.fromhex((HERE / "rebuilt.hex").read_text())
    if args.rebuild:
        ring.require(rebuild() == saved, "compiled symbols changed")
        print(ring.COMPILER, "release ThinLTO overflow checks, tikv-jemallocator 0.6.0")
    result = replay(saved)
    ring.require(result == json.loads((HERE / "records.json").read_text()), "record drift")
    for row in result["records"]:
        print(row["start"], row["size"], "raw-equal bytes,", row["layout"])
    for edge in result["incoming_calls"]:
        print(edge["pc"], "calls", edge["destination"])
