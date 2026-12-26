"""Verification for the RE-001-aggregate-sum-getter-115 packet.

Checks, in order: the work binary digest against provenance, the packet
manifest, verbatim excerpt regeneration, sampled instruction bytes
against a fresh objdump run and the raw binary (including three extra
gate instructions picked at random), the FDE records, the census, the
call-site and tail-jump raw bytes, and the model tests. Exits nonzero
on the first failure and prints ALL CHECKS PASSED only when every
check passes.

Run from the repository root:
  python3 research/work-items/RE-001-aggregate-sum-getter-115/verify.py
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
    0x5EEB650: "f30f1efa",        # endbr64 (getter entry)
    0x5EEB654: "53",              # push %rbx
    0x5EEB655: "488bbf88070000",  # mov 0x788(%rdi),%rdi (member load)
    0x5EEB65F: "e86c13eaff",      # call stub 0x5d8c9d0
    0x5EEB664: "488903",          # mov %rax,(%rbx) (store to *out)
    0x5EEB667: "b801000000",      # mov $0x1,%eax (return 1)
    0x5EEB66D: "c3",              # ret (getter)
    0x5D8C9D0: "f30f1efa",        # endbr64 (stub entry)
    0x5D8C9D4: "488b7f30",        # mov 0x30(%rdi),%rdi (object load)
    0x5D8C9D8: "e9d3e21d00",      # jmp aggregate 0x5f6acb0 (tail jump)
    0x5F6ACB0: "f30f1efa",        # endbr64 (aggregate entry)
    0x5F6ACB4: "48634750",        # movslq 0x50(%rdi),%rax (count)
    0x5F6ACBA: "0f8ea8000000",    # jle (count <= 0 arm)
    0x5F6ACC0: "4c8b97d80a0000",  # mov 0xad8(%rdi),%r10 (group base)
    0x5F6AD3A: "66480f7ec8",      # movq %xmm1,%rax (pair sum fold)
    0x5F6AD64: "4889d0",          # mov %rdx,%rax (return total)
    0x5F6AD67: "c3",              # ret (aggregate)
    0x5F6AD68: "31d2",            # xor %edx,%edx (zero-count total)
}
GATE_SAMPLES = {
    0x5EEB65C: "4889f3",          # mov %rsi,%rbx (out saved)
    0x5F6ACD8: "498b0a",          # mov (%r10),%rcx (group begin)
    0x5F6AD50: "488b01",          # mov (%rcx),%rax (lone element)
}
# Call sites: (address, call/jump bytes, bytes of the immediately
# following instruction, or None when the next bytes are padding).
CALL_SITES = {
    0x5EEB65F: ("e86c13eaff", "488903"),
    0x5D8C9D8: ("e9d3e21d00", None),
}
WINDOWS = [
    ("0x5eeb650", "0x5eeb66e", "function_0x5eeb650.txt"),
    ("0x5d8c9d0", "0x5d8c9dd", "function_0x5d8c9d0.txt"),
    ("0x5f6acb0", "0x5f6ad6e", "function_0x5f6acb0.txt"),
]
EXPECTED_CENSUS = {
    "0x5eeb650": {"direct_calls": [],
                  "tail_jumps": [],
                  "qword_hits": [], "relative_addend_hits": [],
                  "qword_hits_whole_file": []},
    "0x5d8c9d0": {"direct_calls": ["0x5e69df3", "0x5eeb65f"],
                  "tail_jumps": [],
                  "qword_hits": [], "relative_addend_hits": [],
                  "qword_hits_whole_file": []},
    "0x5f6acb0": {"direct_calls": [],
                  "tail_jumps": ["0x5d8c9d8"],
                  "qword_hits": [], "relative_addend_hits": [],
                  "qword_hits_whole_file": []},
}
EXPECTED_FRAMES = [
    "pc=0000000005eeb650..0000000005eeb66e",
    "pc=0000000005d8c9d0..0000000005d8c9dd",
    "pc=0000000005f6acb0..0000000005f6ad6e",
]


def fail(msg):
    print("FAIL: %s" % msg, file=sys.stderr)
    return 1


EXPECTED_RELOCATIONS_EXACT = ['RELA scan (whole file, .rela.dyn file range 0x6be8+0x163cc8, .rela.plt 0x16a8b0+0x1a10):', 'rela.dyn: addend hits for the window starts 0x5eeb650, 0x5d8c9d0 and 0x5f6acb0: none', 'rela.plt: addend hits for the same starts: none', '', 'In-window rip-relative references: none in any window.', 'No window uses %fs:0x28 (no stack canary in any window).', 'PLT calls in-window: none. Direct calls in-window: in 0x5eeb650, 0x5d8c9d0 at 0x5eeb65f; the stub has no call (tail jump to 0x5f6acb0 at 0x5d8c9d8); the aggregate has no calls.', 'Whole-file qword scan for all three window starts (8-byte little-endian): no occurrence of any.']

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

EXPECTED_RECORDS_EXACT = {'artifact': {'path': 'work/hl-node-115.bin', 'provenance_path': 'artifacts/node/115/hl-node', 'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'}, 'branch_sites': [{'containing_window': '0x5eeb650..0x5eeb66e', 'kind': 'direct_call', 'note': 'getter calls the forwarding stub with the member at [outer + 0x788]', 'site': '0x5eeb65f', 'target': '0x5d8c9d0'}, {'containing_window': '0x5d8c9d0..0x5d8c9dd', 'kind': 'tail_jump', 'note': 'stub tail-jumps to the aggregate with the object at [member + 0x30]; the aggregate return passes through', 'site': '0x5d8c9d8', 'target': '0x5f6acb0'}], 'census': {'0x5d8c9d0': {'direct_calls': ['0x5e69df3', '0x5eeb65f'], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': []}, '0x5eeb650': {'direct_calls': [], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': []}, '0x5f6acb0': {'direct_calls': [], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': ['0x5d8c9d8']}}, 'field_records': [{'access': 'read', 'note': 'getter loads the member object from [outer + 0x788] before calling the stub', 'object': 'outer', 'offset': '0x788'}, {'access': 'read', 'note': 'stub loads the aggregate object from [member + 0x30] before tail-jumping to the aggregate', 'object': 'member', 'offset': '0x30'}, {'access': 'read', 'note': 'aggregate reads the signed 32-bit group count from [obj + 0x50]; count <= 0 returns 0 at once', 'object': 'aggregate_object', 'offset': '0x50'}, {'access': 'read', 'note': 'aggregate reads the group array base from [obj + 0xad8]; groups are 24-byte entries, each with a begin pointer at +0 and an end pointer at +8', 'object': 'aggregate_object', 'offset': '0xad8'}, {'access': 'read', 'note': "for every pointer in a group's [begin, end) range the aggregate adds the qword at [pointer + 0x10] to the running total", 'object': 'group_element_target', 'offset': '0x10'}], 'non_claims': ['Object contents beyond outer + 0x788, member + 0x30, aggregate + 0x50/+ 0xad8, and group-element + 0x10 are not modelled', 'The third qword of each 24-byte group entry is never read and is not modelled', "The stub's second caller, site 0x5e69df3 in 0x5e68fd0..0x5e6b82a, is recorded by site only; that function's internals were not read and its argument setup is not claimed", 'Neighbouring getter 0x5eeb630 and its target 0x5f91010 are not covered; they need their own scope check', 'The SIMD pairing in the aggregate is an implementation detail: the observable sum is the plain sum of the + 0x10 fields, which the model implements directly'], 'semantics': {'aggregate_sum': 'count = signed32([obj + 0x50]); if count <= 0 return 0; total = 0; for each of the first count 24-byte groups at [obj + 0xad8]: for each pointer p in [group.begin, group.end): total += [p + 0x10] (64-bit wrapping); return total', 'forwarding_stub': 'tail-jump to 0x5f6acb0 with rdi = [member + 0x30]; no ret of its own', 'getter': '*out = aggregate_sum([[outer + 0x788] + 0x30]); return 1 unconditionally; no null check'}, 'task_id': 'RE-001', 'windows': [{'cie': 0, 'end': '0x5eeb66e', 'excerpt': 'function_0x5eeb650.txt', 'fde_length': '0x18', 'fde_offset': '0x357040', 'lsda': False, 'name': 'getter', 'size_bytes': 30, 'start': '0x5eeb650'}, {'cie': 0, 'end': '0x5d8c9dd', 'excerpt': 'function_0x5d8c9d0.txt', 'fde_length': '0x10', 'fde_offset': '0x34bbf8', 'lsda': False, 'name': 'forwarding_stub', 'size_bytes': 13, 'start': '0x5d8c9d0'}, {'cie': 0, 'end': '0x5f6ad6e', 'excerpt': 'function_0x5f6acb0.txt', 'fde_length': '0x10', 'fde_offset': '0x35dcd8', 'lsda': False, 'name': 'aggregate_sum', 'size_bytes': 286, 'start': '0x5f6acb0'}]}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if relocations_exact_mismatch(open(_exact_dir / 'relocations.txt').read().splitlines()):
        raise AssertionError('relocations.txt exact mismatch')
    if records_exact_mismatch(_exact_json.load(open(_exact_dir / 'records.json'))):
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
        [sys.executable, "tests/test_aggregate_sum_getter_115.py"],
        cwd=REPO_ROOT, capture_output=True, text=True)
    if proc.returncode != 0:
        return fail("model tests failed: %s%s" % (proc.stdout, proc.stderr))
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
