"""Verification for the RE-001-distinct-sum-getter-115 packet.

Checks, in order: the work binary digest against provenance, the packet
manifest, verbatim excerpt regeneration, sampled instruction bytes
against a fresh objdump run and the raw binary (including three extra
gate instructions picked at random), the FDE records, the census, the
call-site and tail-jump raw bytes, and the model tests. Exits nonzero
on the first failure and prints ALL CHECKS PASSED only when every
check passes.

Run from the repository root:
  python3 research/work-items/RE-001-distinct-sum-getter-115/verify.py
"""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY = REPO_ROOT / "work" / "hl-node-115.bin"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# (address, expected raw bytes) sampled from the verbatim excerpts.
# File offset = virtual address - 0x1000 for the .text section.
SAMPLES = {
    0x5EEB630: "f30f1efa",        # endbr64 (getter entry)
    0x5EEB634: "53",              # push %rbx
    0x5EEB635: "488bbf88070000",  # mov 0x788(%rdi),%rdi (member load)
    0x5EEB63F: "e86c13eaff",      # call stub 0x5d8c9b0
    0x5EEB644: "488903",          # mov %rax,(%rbx) (store to *out)
    0x5EEB647: "b801000000",      # mov $0x1,%eax (return 1)
    0x5EEB64D: "c3",              # ret (getter)
    0x5D8C9B0: "f30f1efa",        # endbr64 (stub entry)
    0x5D8C9B4: "488b7f28",        # mov 0x28(%rdi),%rdi (object load)
    0x5D8C9B8: "e953462000",      # jmp distinct sum 0x5f91010
    0x5F91010: "f30f1efa",        # endbr64 (distinct sum entry)
    0x5F91025: "4c8bb728100000",  # mov 0x1028(%rdi),%r14 (cycle link)
    0x5F91092: "418b5650",        # mov 0x50(%r14),%edx (group count)
    0x5F9109B: "7e73",            # jle (count <= 0 arm)
    0x5F910A0: "498b8ed80a0000",  # mov 0xad8(%r14),%rcx (group base)
    0x5F910C0: "488b3b",          # mov (%rbx),%rdi (element load)
    0x5F910C9: "488b4f08",        # mov 0x8(%rdi),%rcx (key load)
    0x5F91217: "e894f9ffff",      # call insert 0x5f90bb0
    0x5F91223: "4c036810",        # add 0x10(%rax),%r13 (first-only add)
    0x5F911A0: "4c89e8",          # mov %r13,%rax (return total)
    0x5F911AD: "c3",              # ret (distinct sum)
}
GATE_SAMPLES = {
    0x5F91035: "64488b042528000000",  # mov %fs:0x28,%rax (canary load)
    0x5F91140: "488b442418",          # mov 0x18(%rsp),%rax (bucket count)
    0x5F911B5: "4889c8",              # mov %rcx,%rax (hash input)
}
# Call sites: (address, call/jump bytes, bytes of the immediately
# following instruction, or None when the next bytes are padding).
CALL_SITES = {
    0x5EEB63F: ("e86c13eaff", "488903"),
    0x5D8C9B8: ("e953462000", None),
    0x5F91217: ("e894f9ffff", "488b03"),
}
WINDOWS = [
    ("0x5eeb630", "0x5eeb64e", "function_0x5eeb630.txt"),
    ("0x5d8c9b0", "0x5d8c9bd", "function_0x5d8c9b0.txt"),
    ("0x5f91010", "0x5f91253", "function_0x5f91010.txt"),
]
EXPECTED_CENSUS = {
    "0x5eeb630": {"direct_calls": [],
                  "tail_jumps": [],
                  "qword_hits": [], "relative_addend_hits": [],
                  "qword_hits_whole_file": []},
    "0x5d8c9b0": {"direct_calls": ["0x5eeb63f"],
                  "tail_jumps": [],
                  "qword_hits": [], "relative_addend_hits": [],
                  "qword_hits_whole_file": []},
    "0x5f91010": {"direct_calls": [],
                  "tail_jumps": ["0x5d8c9b8"],
                  "qword_hits": [], "relative_addend_hits": [],
                  "qword_hits_whole_file": []},
}
EXPECTED_FRAMES = [
    "pc=0000000005eeb630..0000000005eeb64e",
    "pc=0000000005d8c9b0..0000000005d8c9bd",
    "pc=0000000005f91010..0000000005f91253",
]


def fail(msg):
    print("FAIL: %s" % msg, file=sys.stderr)
    return 1


EXPECTED_RECORDS_JSON_EXACT = {'artifact': {'path': 'work/hl-node-115.bin', 'provenance_path': 'artifacts/node/115/hl-node', 'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'}, 'branch_sites': [{'containing_window': '0x5eeb630..0x5eeb64e', 'kind': 'direct_call', 'note': 'getter calls the forwarding stub with the member at [outer + 0x788]', 'site': '0x5eeb63f', 'target': '0x5d8c9b0'}, {'containing_window': '0x5d8c9b0..0x5d8c9bd', 'kind': 'tail_jump', 'note': 'stub tail-jumps to the distinct sum with the object at [member + 0x28]; the distinct sum return passes through', 'site': '0x5d8c9b8', 'target': '0x5f91010'}, {'containing_window': '0x5f91010..0x5f91253', 'kind': 'direct_call', 'note': 'distinct sum calls the insert callee with (set, element + 0x08); insert internals left by contract', 'site': '0x5f91217', 'target': '0x5f90bb0'}], 'census': {'0x5d8c9b0': {'direct_calls': ['0x5eeb63f'], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': []}, '0x5eeb630': {'direct_calls': [], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': []}, '0x5f91010': {'direct_calls': [], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': ['0x5d8c9b8']}}, 'field_records': [{'access': 'read', 'note': 'getter loads the member object from [outer + 0x788] before calling the stub', 'object': 'outer', 'offset': '0x788'}, {'access': 'read', 'note': 'stub loads the distinct-sum head object from [member + 0x28] before tail-jumping to the distinct sum', 'object': 'member', 'offset': '0x28'}, {'access': 'read', 'note': 'distinct sum reads the next cycle node from [node + 0x1028]; the walk stops when the node equals the head object', 'object': 'cycle_node', 'offset': '0x1028'}, {'access': 'read', 'note': 'distinct sum reads the signed 32-bit group count from [node + 0x50]; count <= 0 skips that node', 'object': 'cycle_node', 'offset': '0x50'}, {'access': 'read', 'note': 'distinct sum reads the group array base from [node + 0xad8]; groups are 24-byte entries, each with a begin pointer at +0 and an end pointer at +8', 'object': 'cycle_node', 'offset': '0xad8'}, {'access': 'read', 'note': "for every pointer in a group's [begin, end) range the distinct sum reads the element pointer, then the key at [element + 0x08] for the membership test", 'object': 'group_element', 'offset': '0x08'}, {'access': 'read', 'note': 'only on a first occurrence does the distinct sum add the qword at [element + 0x10] to the running total', 'object': 'group_element', 'offset': '0x10'}], 'non_claims': ['Object contents beyond outer + 0x788, member + 0x28, cycle node + 0x50/+ 0xad8/+ 0x1028, and group-element + 0x08/+ 0x10 are not modelled', 'The third qword of each 24-byte group entry is never read and is not modelled', "The head object's own groups are never summed; only the cycle nodes after it are visited", "The insert callee 0x5f90bb0 was not read; the set-node layout and the insert's bucket mechanics are by contract, and only the observable membership contract is pinned", 'The landing pad at 0x5f91247 jumps to 0x5f90fe2 outside this window; that code was not read and is not modelled', 'The getter has no callers file-wide, so no external caller argument setup is claimed', 'Neighbouring getter 0x5eeb6a0 and its target 0x5f6cb70 are not covered; they need their own scope check'], 'semantics': {'distinct_sum': 'node = [head + 0x1028]; if node == head return 0; total = 0; seen = {}; while node != head: count = signed32([node + 0x50]); if count > 0: for each of the first count 24-byte groups at [node + 0xad8]: for each pointer p in [group.begin, group.end): element = *p; key = [element + 0x08]; if key not in seen: insert(set, element + 0x08) by contract, seen.add(key), total += [element + 0x10] (64-bit wrapping); node = [node + 0x1028]; destroy the local set, check the stack canary, return total', 'forwarding_stub': 'tail-jump to 0x5f91010 with rdi = [member + 0x28]; no ret of its own', 'getter': '*out = distinct_sum([[outer + 0x788] + 0x28]); return 1 unconditionally; no null check'}, 'task_id': 'RE-001', 'windows': [{'cie': 0, 'end': '0x5eeb64e', 'excerpt': 'function_0x5eeb630.txt', 'fde_length': '0x18', 'fde_offset': '0x357024', 'lsda': False, 'name': 'getter', 'size_bytes': 30, 'start': '0x5eeb630'}, {'cie': 0, 'end': '0x5d8c9bd', 'excerpt': 'function_0x5d8c9b0.txt', 'fde_length': '0x10', 'fde_offset': '0x34bbd0', 'lsda': False, 'name': 'forwarding_stub', 'size_bytes': 13, 'start': '0x5d8c9b0'}, {'cie': 7537200, 'end': '0x5f91253', 'excerpt': 'function_0x5f91010.txt', 'fde_length': '0x50', 'fde_offset': '0x74a520', 'lsda': True, 'name': 'distinct_sum', 'size_bytes': 581, 'start': '0x5f91010'}]}

def records_json_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_JSON_EXACT else 'records.json'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if records_json_exact_mismatch(_exact_json.load(open(_exact_dir / 'records.json'))):
        raise AssertionError('records.json exact mismatch')
    data = BINARY.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        return fail("work binary digest mismatch")
    # Manifest: every listed file hashes to its recorded value.
    manifest = (PACKET_DIR / "MANIFEST.sha256").read_text().splitlines()
    for line in manifest:
        digest, name = line.split(None, 1)
        path = PACKET_DIR / name.strip()
        if not path.exists():
            return fail("manifest file missing: %s" % name)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            return fail("manifest hash mismatch: %s" % name)
    # Excerpt regeneration byte-for-byte from a fresh objdump run.
    proc = subprocess.run(
        [sys.executable, str(PACKET_DIR / "export_excerpts.py")],
        cwd=REPO_ROOT, capture_output=True, text=True)
    if proc.returncode != 0:
        return fail("export_excerpts.py failed: %s" % proc.stderr)
    for start, stop, name in WINDOWS:
        proc = subprocess.run(
            ["objdump", "-d", "--start-address=%s" % start,
             "--stop-address=%s" % stop, "work/hl-node-115.bin"],
            cwd=REPO_ROOT, capture_output=True, text=True)
        if proc.stdout != (PACKET_DIR / name).read_text():
            return fail("excerpt mismatch after regeneration: %s" % name)
    # Sampled + gate instruction bytes vs the raw binary.
    for addr, hexbytes in list(SAMPLES.items()) + list(GATE_SAMPLES.items()):
        off = addr - 0x1000
        raw = data[off:off + len(bytes.fromhex(hexbytes))].hex()
        if raw != hexbytes:
            return fail("raw bytes mismatch at %#x: %s != %s"
                        % (addr, raw, hexbytes))
    # FDE records.
    frames = (PACKET_DIR / "frames.txt").read_text()
    for expected in EXPECTED_FRAMES:
        if expected not in frames:
            return fail("missing FDE record: %s" % expected)
    # Census.
    proc = subprocess.run(
        [sys.executable, str(PACKET_DIR / "census.py")],
        cwd=REPO_ROOT, capture_output=True, text=True)
    if proc.returncode != 0:
        return fail("census.py failed: %s" % proc.stderr)
    census = json.loads(proc.stdout)
    for target, expected in EXPECTED_CENSUS.items():
        got = census[target]
        for key, value in expected.items():
            if got[key] != value:
                return fail("census mismatch %s %s: %r != %r"
                            % (target, key, got[key], value))
    # Call-site and tail-jump raw bytes.
    for addr, (call_bytes, next_bytes) in CALL_SITES.items():
        off = addr - 0x1000
        raw = data[off:off + len(bytes.fromhex(call_bytes))].hex()
        if raw != call_bytes:
            return fail("call bytes mismatch at %#x" % addr)
        if next_bytes is not None:
            nxt = data[off + len(bytes.fromhex(call_bytes)):
                       off + len(bytes.fromhex(call_bytes))
                       + len(bytes.fromhex(next_bytes))].hex()
            if nxt != next_bytes:
                return fail("following bytes mismatch at %#x" % addr)
    # Model tests.
    proc = subprocess.run(
        [sys.executable, "tests/test_distinct_sum_getter_115.py"],
        cwd=REPO_ROOT, capture_output=True, text=True)
    if proc.returncode != 0:
        return fail("model tests failed: %s%s" % (proc.stdout, proc.stderr))
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
