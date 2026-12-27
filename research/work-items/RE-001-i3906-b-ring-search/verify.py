#!/usr/bin/env python3
"""Replay node #115 deque searches. Neither ELF is executed."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = ROOT / "research/byte-windows/foundation-b-ring-search.json"
COMPILER = "rustc 1.95.0 (59807616e 2026-04-14)"
CASES = {
    596: ("(i32,u32,u32) key, 40-byte row", (0x4552940,)),
    482: ("(u64,bool) key, 40-byte row", (0x45580D0, 0x45582C0, 0x455A070)),
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def text_at(data, start, size):
    # Callers may hand over a mutated bytearray/memoryview image;
    # that is the same input bytes, so normalise before parsing.
    # Anything else (e.g. an int or a list of ints) is not an image
    # and must not be spelled as ELF bytes via bytes(data).
    # Identity, not membership: `type(data) in (...)` would honour a
    # lying metaclass __eq__ and let a fake reach bytes(data).
    require(type(data) is bytes or type(data) is bytearray
            or type(data) is memoryview,
            "image must be exact bytes, bytearray, or memoryview")
    if type(data) is not bytes:
        data = bytes(data)
    text, = (s for s in sections(data) if s["name"] == ".text")
    delta = start - text["address"]
    require(0 <= delta and delta + size <= text["size"], "outside .text")
    offset = text["offset"] + delta
    return data[offset:offset + size]


def rebuild():
    require(subprocess.check_output(["rustc", "-V"], text=True).strip() == COMPILER,
            "wrong compiler")
    out = ROOT / "work/foundation-b-ring-search"
    subprocess.run(["cargo", "build", "--release", "--offline", "--locked",
                    "--target-dir", out], cwd=HERE, check=True)
    binary = out / "release/foundation_upper"
    data = binary.read_bytes()
    symbols = subprocess.check_output(["nm", "-S", "-C", binary], text=True)
    built = {}
    for line in symbols.splitlines():
        if not line.endswith("alloc::collections::vec_deque::VecDeque<T,A>::binary_search_by"):
            continue
        address, size, kind, _ = line.split(maxsplit=3)
        size = int(size, 16)
        require(kind in ("t", "T") and size not in built, "ambiguous symbol")
        built[size] = text_at(data, int(address, 16), size)
    require(built.keys() == CASES.keys(), "unexpected compiled extents")
    return b"".join(built[size] for size in CASES)


def check_leaf(body):
    # A full raw match alone would not rule out equal displacements pointing
    # to different imports. Require every control transfer to stay local.
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "function"
        path.write_bytes(body)
        output = subprocess.check_output(
            ["objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "-Mintel",
             "--no-show-raw-insn", path], text=True)
    instructions = re.findall(r"^\s*([0-9a-f]+):\s+([^\n]+)", output, re.M)
    addresses = {int(a, 16) for a, _ in instructions}
    require(0 in addresses, "no entry instruction")
    for _, insn in instructions:
        op = insn.split()[0]
        require("rip" not in insn and "call" not in insn and "(bad)" not in insn
                and "ds:0x" not in insn and "abs" not in insn, "external reference")
        if op.startswith("j"):
            dest = insn.split()[1]
            require(dest.startswith("0x") and int(dest, 16) in addresses, "nonlocal branch")
    return len(instructions)


def compare(data, fdes, bodies):
    rows = []
    offset = 0
    for size, (layout, starts) in CASES.items():
        body = bodies[offset:offset + size]
        for start in starts:
            fde = fdes[start]
            require(fde["start"] == start and fde["end"] == start + size
                    and fde["lsda"] is None, "wrong FDE extent or LSDA")
            target = text_at(data, start, size)
            require(target == body, f"raw mismatch at {start:#x}")
            rows.append(dict(start=hex(start), end=hex(start + size), fde=hex(fde["fde"]),
                             layout=layout, size=size, offset=offset,
                             instructions=check_leaf(body), raw_equal_bytes=size,
                             compiled_sha256=digest(body), target_sha256=digest(target),
                             relocations=[], external_references=[]))
        offset += size
    require(len(bodies) == offset, "unexpected trailing bytes")
    return dict(target_sha256=SHA, compiler=COMPILER, component="foundation",
                dependency="rust-alloc", identity=False, records=rows)


def replay(bodies):
    data = TARGET.read_bytes()
    require(len(data) == 105896032 and digest(data) == SHA, "wrong node")
    fdes = {f["start"]: f for f in eh_frame_records(data)[1] if f["start"] >= 0x4000000}
    return compare(data, fdes, bodies)


EXPECTED_OFFLINE_LOG_EXACT = ['rustc 1.95.0 (59807616e 2026-04-14) release ThinLTO overflow checks, tikv-jemallocator 0.6.0', '0x4552940 596 raw-equal bytes, 193 instructions', '0x45580d0 482 raw-equal bytes, 151 instructions', '0x45582c0 482 raw-equal bytes, 151 instructions', '0x455a070 482 raw-equal bytes, 151 instructions', 'No relocations, calls or external data references. Foundation identity open.', 'test_digest_extents_and_registry (tests.test_foundation_b_ring_search_115.RingSearch.test_digest_extents_and_registry) ... ok', 'test_external_reference_controls (tests.test_foundation_b_ring_search_115.RingSearch.test_external_reference_controls) ... ok', 'test_wrong_extent_and_corrupt_symbol (tests.test_foundation_b_ring_search_115.RingSearch.test_wrong_extent_and_corrupt_symbol) ... ok', '', '----------------------------------------------------------------------', 'Ran 3 tests', '', 'OK', 'test ring_search::tests::flag_breaks_ties_after_unsigned_word ... ok', 'test ring_search::tests::signed_first_field_then_unsigned_tiebreaks ... ok']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    saved = (HERE / "rebuilt.hex").read_text()
    bodies = bytes.fromhex(saved)
    if args.rebuild:
        require(rebuild() == bodies, "independent compilation differs")
        print(COMPILER, "release ThinLTO overflow checks, tikv-jemallocator 0.6.0")
    result = replay(bodies)
    require(result == json.loads((HERE / "records.json").read_text()), "record drift")
    for r in result["records"]:
        print(r["start"], r["size"], "raw-equal bytes,", r["instructions"], "instructions")
    print("No relocations, calls or external data references. Foundation identity open.")


if __name__ == "__main__":
    main()
