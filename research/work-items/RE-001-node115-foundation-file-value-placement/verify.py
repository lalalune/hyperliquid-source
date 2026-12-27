"""RE-001 #3906. Bind the six read_value fields from a separate rate-limit caller."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
OLD = HERE.with_name("RE-001-node115-foundation-file-value")
prev = runpy.run_path(str(OLD / "verify.py"))
read, require, sha = (prev[k] for k in ("read", "require", "sha"))
START = 0x565c340
PEER = 0x59db573
ERROR_HASH = "f2c2f52b9e9d3677485c2706f20630d828cef2b48458d90d08198f99fb128c90"
LIMITED_HASH = "1dc2923bdbbebe6807ef324d24665ffd55d3dc6c66e37397e25e33639e04447b"
# Instructions in the rate-limit path, in the order of the compiler operands.
USES = (
    (0x59db5a4, b"\x48\x8d\x05", "borrowed error"),
    (0x59db5b0, b"\x48\x8d\x05", "load message"),
    (0x59db5d0, b"\x48\x8d\x05", "limited display"),
    (0x59db5dc, b"\x48\x8d\x35", "outer template"),
    (0x59db5e3, b"\x48\x8d\x0d", "caller location"),
    (0x59db5f2, b"\xff\x15", "report slot"),
)


def bindings(image):
    require(image.fde(PEER) == (0x59db3a0, 0x59db6f4), "peer FDE")
    require(read(image, PEER, 7) == bytes.fromhex("49837e6000747e") and
            read(image, 0x59db5fb, 4) == bytes.fromhex("49f76640"), "peer error and value")
    result = []
    for pc, opcode, role in USES:
        require(read(image, pc, len(opcode)) == opcode, "peer instruction")
        field = pc + len(opcode)
        dest = field + 4 + struct.unpack("<i", read(image, field, 4))[0]
        result.append(dict(peer=hex(pc), role=role, destination=dest))
    error, message, limited, outer, loc, slot = [row["destination"] for row in result]
    template = b"\x28Last load of FileModTimeTracker failed: \xc0\0"
    require(read(image, message, len(template)) == template, "message")
    require(outer == 0x43b857 and read(image, outer, 2) == b"\xc0\0", "format")
    links = image.relative()
    require(loc in links and image.location(loc, links) == ("base/src/file_mod_time_tracker.rs", 62, 13),
            "report location")
    require(links.get(slot) == 0x150b310, "report binding")
    # Both callback extents and their nested references reproduce in the parent replay.
    for va, size, digest in [(error, 11, ERROR_HASH), (limited, 120, LIMITED_HASH)]:
        require(sha(read(image, va, size)) == digest and image.exact_fde(va) == (va, va+size),
                "formatter")
    return result


def place(image, source, fields):
    require(len(source) == 174, "source extent")
    body = bytearray(source)
    entries = bindings(image)
    for field, row in zip(fields, entries, strict=True):
        off = field["offset"]
        require(field["kind"] == (9 if row["role"] == "report slot" else 2)
                and field["addend"] == -4, "relocation")
        require(0 <= off <= len(body)-4 and body[off:off+4] == bytes(4), "placeholder")
        delta = row["destination"] + field["addend"] - (START + off)
        struct.pack_into("<i", body, off, delta)
        row.update(field, displacement=delta)
    return bytes(body), entries


EXPECTED_OFFLINE_LOG_EXACT = ['RE-001-node115-foundation-file-value a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 rustc 1.95.0 (59807616e 2026-04-14)', "0x565c340 {'bytes': 174, 'raw_equal_bytes': 153, 'relocation_bytes': 24, 'non_relocation_bytes': 150, 'equal_non_relocation_bytes': 150, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [79, 80, 81, 82, 91, 92, 93, 94, 123, 124, 125, 135, 136, 137, 138, 142, 143, 144, 161, 162, 163], 'non_relocation_difference_offsets': []}", "0x4e395b0 {'bytes': 11, 'raw_equal_bytes': 7, 'relocation_bytes': 4, 'non_relocation_bytes': 7, 'equal_non_relocation_bytes': 7, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [7, 8, 9, 10], 'non_relocation_difference_offsets': []}", "0x582a220 {'bytes': 120, 'raw_equal_bytes': 103, 'relocation_bytes': 20, 'non_relocation_bytes': 100, 'equal_non_relocation_bytes': 100, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [26, 27, 28, 38, 39, 40, 45, 46, 47, 48, 61, 62, 63, 103, 104, 105, 106], 'non_relocation_difference_offsets': []}", 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 0x565c340 174/174 raw equal, six references from 0x59db573', 'test_exact_record (tests.test_foundation_file_value_placement_115.FileValuePlacementTests.test_exact_record) ... ok', 'test_invalid_source (tests.test_foundation_file_value_placement_115.FileValuePlacementTests.test_invalid_source) ... ok', 'test_placement_without_selector_bytes (tests.test_foundation_file_value_placement_115.FileValuePlacementTests.test_placement_without_selector_bytes) ... ok', 'test_redirect_peer_operands (tests.test_foundation_file_value_placement_115.FileValuePlacementTests.test_redirect_peer_operands) ... ok', 'test_complete_comparisons (tests.test_foundation_file_value_115.FileValueTests.test_complete_comparisons) ... ok', 'test_data (tests.test_foundation_file_value_115.FileValueTests.test_data) ... ok', 'test_each_code_byte_including_displacements (tests.test_foundation_file_value_115.FileValueTests.test_each_code_byte_including_displacements) ... ok', 'test_wrong_kind_addend_and_extent (tests.test_foundation_file_value_115.FileValueTests.test_wrong_kind_addend_and_extent) ... ok', '', '----------------------------------------------------------------------', 'Ran 8 tests in 0.614s', '', 'OK', 'test runtime_utils::file_mod_time_tracker::value_tests::cached_read_truncates_at_a_character_boundary ... ok', 'test runtime_utils::file_mod_time_tracker::value_tests::report_includes_the_prefix_in_the_limit ... ok', 'test result: ok. 41 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.19s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 14 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.13s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.13s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def verify(image):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    raw = bytes.fromhex((OLD / "rebuilt.hex").read_text())[:174]
    fields = json.loads((OLD / "records.json").read_bytes())["records"][0]["relocations"]
    body, entries = place(image, raw, fields)
    require(image.exact_fde(START) == (START, START+len(body)), "selector FDE")
    target = read(image, START, len(body))
    require(body == target, "placed selector")
    return body, dict(sha256=prev["v"]["shared"]["SHA256"], compiler=prev["v"]["RUST"],
                      start=START, end=START+len(body), bindings=entries,
                      unplaced_sha256=sha(raw), placed_sha256=sha(body), target_sha256=sha(target),
                      raw_equal_bytes=len(body), relocations=[])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    code, report = verify(prev["v"]["load_image"]())
    for name, result in (("records.json", json.dumps(report, indent=2)), ("placed.hex", code.hex())):
        if args.save:
            (HERE / name).write_text(result + "\n")
        require((HERE / name).read_text() == result + "\n", name)
    print(report["sha256"], hex(START), "174/174 raw equal, six references from", hex(PEER))
