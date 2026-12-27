"""Checker for the RE-001-lazy-materialize-predicate-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-lazy-materialize-predicate-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run; predicate
instructions byte-for-byte against a fresh objdump run and the raw
binary; the FDE range against a fresh frame dump; census
consistency (callers.tsv counts, both predicate call sites,
byte-level spot checks of call sites); the semantic records; and
the model tests.
Prints ALL CHECKS PASSED on success, else raises.
"""

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
BINARY = ROOT / "work" / "hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOWS = [
    ("main.txt", 0x5F77190, 0x5F77326),
]

# (address, raw bytes) spot checks: predicate entry, flag load,
# flag test, p78 compare, oracle call, status compare, flag set,
# return-1 set, error-report call. Byte strings are taken from the
# excerpt byte columns and confirmed against the raw binary by
# this checker itself.
SPOT_BYTES = {
    0x5F77190: "f30f1efa",
    0x5F771A0: "0fb6aeb5000000",
    0x5F771B7: "4084ed",
    0x5F771C0: "48837e7800",
    0x5F7720F: "e8ecf7ffff",
    0x5F77214: "807c241000",
    0x5F77219: "c683b500000001",
    0x5F77220: "757e",
    0x5F7722F: "bd01000000",
    0x5F772EB: "e8707d0500",
}

# (call site, expected target) byte-level spot checks: both direct
# calls of the predicate, inside the two-phase scan 0x5f77330.
SPOT_CALLS = {
    0x5F773AE: 0x5F77190,
    0x5F774ED: 0x5F77190,
}


def fail(message):
    raise AssertionError(message)


def check_digest():
    actual = hashlib.sha256(BINARY.read_bytes()).hexdigest()
    if actual != DIGEST:
        fail("digest mismatch: %s" % actual)
    provenance = json.loads((ROOT / "provenance" / "artifacts.json").read_text())
    entries = [f for f in provenance["files"]
               if f["path"] == "artifacts/node/115/hl-node"]
    if not entries or entries[0]["sha256"] != DIGEST:
        fail("provenance entry mismatch")


def check_manifest():
    lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
    if not lines:
        fail("empty manifest")
    for line in lines:
        digest, name = line.split("  ", 1)
        actual = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
        if actual != digest:
            fail("manifest mismatch for %s" % name)


def objdump_window(start, stop):
    # Run from the repository root with the relative binary path so
    # the objdump header line matches the stored excerpts exactly.
    return subprocess.run(
        ["objdump", "-d", "--start-address=%#x" % start,
         "--stop-address=%#x" % stop, "work/hl-node-115.bin"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout


def check_excerpts():
    for name, start, stop in WINDOWS:
        fresh = objdump_window(start, stop)
        stored = (PACKET / name).read_text()
        if fresh != stored:
            fail("excerpt regeneration mismatch for %s" % name)


def check_status_order(block, flag_write):
    # The intervening mov leaves ZF from cmp intact for jne 0x5f772a0.
    gate = (0x5F77214, 0x5F77219, 0x5F77220)
    if block != b"".join(bytes.fromhex(SPOT_BYTES[va]) for va in gate):
        fail("status compare, flag store or branch changed")
    if flag_write != ("flag set to 1 after comparing the status byte with zero "
                      "and before branching on that comparison"):
        fail("flag_write disagrees with status gate")


def check_spot_bytes():
    data = BINARY.read_bytes()
    record = json.loads((PACKET / "records.json").read_text())
    check_status_order(data[0x5F77214 - 0x1000:0x5F77222 - 0x1000],
                       record["semantics"]["attempt_arm"]["flag_write"])
    dumps = {}
    for name, start, stop in WINDOWS:
        dumps[name] = objdump_window(start, stop)
    for address, hexbytes in SPOT_BYTES.items():
        raw = bytes.fromhex(hexbytes)
        actual = data[address - 0x1000: address - 0x1000 + len(raw)]
        if actual != raw:
            fail("raw byte mismatch at %#x" % address)
        found = False
        for text in dumps.values():
            for line in text.splitlines():
                if line.strip().startswith("%x:" % address):
                    compact = re.sub(r"\s+", "", line)
                    if raw.hex() not in compact:
                        fail("objdump byte mismatch at %#x" % address)
                    found = True
        if not found:
            fail("no objdump line at %#x" % address)
    for site, target in SPOT_CALLS.items():
        raw = data[site - 0x1000: site - 0x1000 + 5]
        if raw[0] != 0xE8:
            fail("spot call at %#x is not a direct call" % site)
        rel = int.from_bytes(raw[1:5], "little", signed=True)
        if site + 5 + rel != target:
            fail("spot call at %#x targets %#x, want %#x"
                 % (site, site + 5 + rel, target))


def check_frames():
    frames = subprocess.run(["objdump", "--dwarf=frames", str(BINARY)],
                            capture_output=True, text=True,
                            check=True).stdout
    stored = (PACKET / "frames.txt").read_text()
    for _, start, stop in WINDOWS:
        token = "pc=%016x..%016x" % (start, stop)
        if token not in frames:
            fail("FDE range missing: %s" % token)
        if token not in stored:
            fail("frames.txt missing range: %s" % token)


def check_census():
    rows = (PACKET / "callers.tsv").read_text().splitlines()
    if rows[0] != "window\tsite\tkind":
        fail("callers.tsv header mismatch")
    body = rows[1:]
    counts = {}
    sites = set()
    for row in body:
        window, site, kind = row.split("\t")
        counts[window] = counts.get(window, 0) + 1
        sites.add((window, site))
        if kind != "call":
            fail("unexpected kind in callers.tsv: %s" % kind)
    if counts != {"predicate": 2}:
        fail("callers.tsv counts mismatch: %r" % counts)
    for site in ("0x5f773ae", "0x5f774ed"):
        if ("predicate", site) not in sites:
            fail("predicate call site missing from callers.tsv: %s" % site)
    record = json.loads((PACKET / "records.json").read_text())
    census = record["census"]
    if census["predicate"]["direct_calls"] != ["0x5f773ae", "0x5f774ed"]:
        fail("records predicate census mismatch")
    if census["predicate"]["tail_jumps"] != []:
        fail("records predicate tail jumps mismatch")
    if census["predicate"]["stored_qwords"] != 0:
        fail("records predicate stored qwords mismatch")
    if census["predicate"]["relative_addends"] != 0:
        fail("records predicate relative addends mismatch")


def check_records():
    record = json.loads((PACKET / "records.json").read_text())
    if record["task"] != "RE-001":
        fail("records task mismatch")
    window = record["windows"]["predicate"]
    if window["start"] != "0x5f77190" or window["stop"] != "0x5f77326":
        fail("records window range mismatch")
    if window["size_bytes"] != 406:
        fail("records window size mismatch")
    if int(window["stop"], 16) - int(window["start"], 16) != 406:
        fail("records window arithmetic mismatch")
    if record["error_report"]["code"] != 3:
        fail("records error code mismatch")
    blob = json.dumps(record)
    if "endbr64" in blob or "movq" in blob:
        fail("records.json carries instruction-level detail")


def check_model_tests():
    result = subprocess.run(
        [sys.executable, str(ROOT / "tests" / "test_lazy_materialize_predicate_115.py")],
        capture_output=True, text=True)
    if result.returncode != 0:
        fail("model tests failed:\n%s" % result.stdout[-2000:])


EXPECTED_ORDER_LOG_EXACT = ['Original records.json SHA-256 013b4324c697cb503ee947c70e7f75436774dfb1f91730bb4cf7648a32d93a74', "Original semantics.attempt_arm.flag_write (rejected) 'flag set to 1 before the status byte is read, so every attempt marks the element attempted'", "Corrected semantics.attempt_arm.flag_write 'flag set to 1 after comparing the status byte with zero and before branching on that comparison'", 'Only that field changed in records.json', 'Unchanged main.txt e428530d9e0c3a98d611b01ef8a2a3ca85e33eadca6c961fadc5fbf6fb7c4cd9', 'Unchanged frames.txt 3f548968daa36ec3373622909393d4a040326706a003d483ec3d4418ba242b8e', 'Unchanged relocations.txt 3ed4c440d7e161b70bd7f32c22035ccd3d26aeb7f3b2e018f082b4dcd230c741', 'Unchanged callers.tsv fde04d4406751309689be5c725f9b0f6892c54cc351d2c35333a3cb4ca504ff4', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  work/hl-node-115.bin', 'GNU objdump (GNU Binutils) 2.47', '$ objdump -d --start-address=0x5f7720f --stop-address=0x5f77226 work/hl-node-115.bin', '', 'work/hl-node-115.bin:     file format elf64-x86-64', '', '', 'Disassembly of section .text:', '', '0000000005f7720f <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x22eddf>:', ' 5f7720f:\te8 ec f7 ff ff       \tcall   5f76a00 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x22e5d0>', ' 5f77214:\t80 7c 24 10 00       \tcmpb   $0x0,0x10(%rsp)', ' 5f77219:\tc6 83 b5 00 00 00 01 \tmovb   $0x1,0xb5(%rbx)', ' 5f77220:\t75 7e                \tjne    5f772a0 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x22ee70>', ' 5f77222:\t48 8b 04 24          \tmov    (%rsp),%rax', '$ python3 -B tests/test_lazy_materialize_predicate_115.py -v', 'test_all_status_bytes_mark_one_attempt (__main__.PredicateTests.test_all_status_bytes_mark_one_attempt) ... ok', 'test_cached_flag_returns_zero_without_oracle_call (__main__.PredicateTests.test_cached_flag_returns_zero_without_oracle_call) ... ok', 'test_compare_precedes_attempt_store (__main__.PredicateTests.test_compare_precedes_attempt_store) ... ok', 'test_error_status_returns_zero_records_report_and_sets_flag (__main__.PredicateTests.test_error_status_returns_zero_records_report_and_sets_flag) ... ok', 'test_flag_and_status_are_read_as_bytes (__main__.PredicateTests.test_flag_and_status_are_read_as_bytes) ... ok', 'test_fresh_success_copies_all_five_fields_and_returns_one (__main__.PredicateTests.test_fresh_success_copies_all_five_fields_and_returns_one) ... ok', 'test_fresh_success_null_result_returns_zero_but_flag_set (__main__.PredicateTests.test_fresh_success_null_result_returns_zero_but_flag_set) ... ok', 'test_masked_p08_keeps_low_62_bits_only (__main__.PredicateTests.test_masked_p08_keeps_low_62_bits_only) ... ok', 'test_missing_copy_source_leaves_element_fields_untouched (__main__.PredicateTests.test_missing_copy_source_leaves_element_fields_untouched) ... ok', 'test_missing_field_is_guarded (__main__.PredicateTests.test_missing_field_is_guarded) ... ok', 'test_nonzero_p78_returns_zero_without_oracle_call_and_flag_stays (__main__.PredicateTests.test_nonzero_p78_returns_zero_without_oracle_call_and_flag_stays) ... ok', 'test_p78_and_copies_are_read_as_qwords (__main__.PredicateTests.test_p78_and_copies_are_read_as_qwords) ... ok', 'test_packet_records (__main__.PredicateTests.test_packet_records) ... ok', 'test_retry_after_p78_path_then_success (__main__.PredicateTests.test_retry_after_p78_path_then_success) ... ok', 'test_second_call_after_error_is_cached (__main__.PredicateTests.test_second_call_after_error_is_cached) ... ok', 'test_second_call_after_success_is_cached (__main__.PredicateTests.test_second_call_after_success_is_cached) ... ok', 'test_status_gate_rejects_reordering_and_wrong_record (__main__.PredicateTests.test_status_gate_rejects_reordering_and_wrong_record) ... ok', '', '----------------------------------------------------------------------', 'Ran 17 tests in 0.007s', '', 'OK']

def order_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_ORDER_LOG_EXACT else 'order.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if order_log_exact_mismatch(open(_exact_dir / 'order.log').read().splitlines()):
        raise AssertionError('order.log exact mismatch')
    check_digest()
    check_manifest()
    check_excerpts()
    check_spot_bytes()
    check_frames()
    check_census()
    check_records()
    check_model_tests()
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
