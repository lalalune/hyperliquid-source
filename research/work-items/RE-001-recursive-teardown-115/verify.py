"""Verification for the RE-001-recursive-teardown-115 packet.

Checks, in order: the work binary digest against provenance, the packet
manifest, verbatim excerpt regeneration, sampled instruction bytes
against a fresh objdump run and the raw binary (including three extra
gate instructions picked at random), the FDE record, the census, the
call-site raw bytes, and the model tests. Exits nonzero on the first
failure and prints ALL CHECKS PASSED only when every check passes.

Run from the repository root:
  python3 research/work-items/RE-001-recursive-teardown-115/verify.py
"""

import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY = REPO_ROOT / "work" / "hl-node-115.bin"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# (address, expected raw bytes) sampled from the verbatim excerpt.
SAMPLES = {
    0x5F53F50: "4157",            # push %r15 (teardown entry)
    0x5F53F5A: "4883ec28",        # sub $0x28,%rsp
    0x5F53F63: "4885ff",          # test %rdi,%rdi (null-head check)
    0x5F53F71: "488b4018",        # mov 0x18(%rax),%rax (first child)
    0x5F53F83: "488b442408",      # mov 0x8(%rsp),%rax (chain node)
    0x5F53F95: "4d8b7e18",        # mov 0x18(%r14),%r15 (descend)
    0x5F53FAF: "4c8b6318",        # mov 0x18(%rbx),%r12 (descend)
    0x5F53FC2: "488b5518",        # mov 0x18(%rbp),%rdx (descend)
    0x5F53FE1: "e86affffff",      # call self (recursive teardown)
    0x5F53FF2: "e889cd4900",      # call _ZdlPvm@plt (delete)
    0x5F54080: "488b5510",        # mov 0x10(%rbp),%rdx (next sibling)
    0x5F54118: "c3",              # ret
}
GATE_SAMPLES = {
    0x5F53F8C: "4d85f6",          # test %r14,%r14
    0x5F53FD8: "498b7d18",        # mov 0x18(%r13),%rdi (recurse arg)
    0x5F54105: "e962feffff",      # jmp back to chain head
}
# Call sites: (address, call bytes, bytes of the immediately following
# instruction).
CALL_SITES = {
    0x5F53FE1: ("e86affffff", "4c89ef"),
    0x5F54F8E: ("e8bdefffff", "4889df"),
}
CALL_TARGETS = (0x5F53F50,)
WINDOWS = [
    ("0x5f53f50", "0x5f54119", "function_0x5f53f50.txt"),
]
EXPECTED_CENSUS = {
    "0x5f53f50": {"direct_calls": ["0x5f53fe1", "0x5f54f8e"],
                  "tail_jumps": [],
                  "qword_hits": [], "relative_addend_hits": [],
                  "qword_hits_whole_file": []},
}
EXPECTED_FRAMES = [
    "0035c744 0000000000000048 0035c748 FDE cie=00000000 pc=0000000005f53f50..0000000005f54119",
]


def fail(message):
    print("FAIL:", message)
    return 1


def raw_at(data, address, length):
    # .text vaddr base 0x1419300 maps to file offset 0x1418300.
    return data[address - 0x1000:address - 0x1000 + length]


EXPECTED_RECORDS_JSON_EXACT = {'argument': 'chain-head pointer in rdi; returns void; null head returns at once', 'artifact': {'path': 'work/hl-node-115.bin', 'provenance_entry': 'artifacts/node/115/hl-node', 'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'}, 'behavior': {'null_child': 'no-op via the entry null check', 'order': 'depth-first, children before parents, siblings in chain order', 'rule': 'teardown(chain): for each node N in the +0x10 chain from chain, first teardown the chain at N+0x18, then operator_delete(N, 0x30); next and child are read before the delete', 'worked_order': {'delete_order': ['E', 'C', 'D', 'A', 'B'], 'tree': 'A -> B siblings; A child chain C -> D; C child E'}}, 'calls_in_window': {'other_direct_calls': [], 'self_call': '0x5f53fe1', 'self_call_bytes': 'e86affffff'}, 'census': {'direct_calls': ['0x5f53fe1', '0x5f54f8e'], 'qword_hits_in_text': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': []}, 'delete_call': {'size_argument': '0x30', 'symbol': '_ZdlPvm@plt', 'target': '0x63f0d80'}, 'delete_sites': ['0x5f53ff2', '0x5f5400d', '0x5f54028', '0x5f5404d', '0x5f5406b', '0x5f54091', '0x5f540b4', '0x5f540d4', '0x5f540f6'], 'environment_notes': {'plt_calls_in_window': ['_ZdlPvm@plt only'], 'rip_relative_references_in_window': [], 'stack_canary': False}, 'external_caller': {'argument': 'list node + 0x18', 'call_site': '0x5f54f8e', 'call_site_bytes': 'e8bdefffff', 'caller_action_after_return': 'deletes the list node itself', 'function': '0x5f54ee0', 'mapped_by': '#2232'}, 'implementation_shape': {'note': 'the unrolling and the direct recursion have identical observable delete order', 'recursive_call': '0x5f53fe1', 'recursive_call_argument': 'r13 + 0x18', 'unrolled_first_child_levels': ['head', 'stack slot', 'r14', 'r15', 'rbx', 'r12', 'rbp', 'rdx', 'r13']}, 'node': 115, 'node_layout': {'fields_never_read': ['+0x00..+0x0f', '+0x20..+0x2f'], 'first_child': '+0x18', 'next_sibling': '+0x10', 'size_bytes': '0x30'}, 'task': 'RE-001', 'unknowns': ['node type names (no usable symbol for this function)', 'contents of fields +0x00..+0x0f and +0x20..+0x2f', 'callers computing the address arithmetically (not covered by the census)'], 'window': {'end_exclusive': '0x5f54119', 'fde': {'cie': 0, 'cie_pointer_field_offset': '0x35c748', 'eh_frame_offset': '0x35c744', 'length': '0x48', 'lsda': False}, 'size_bytes': 457, 'start': '0x5f53f50'}}

def records_json_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_JSON_EXACT else 'records.json'

EXPECTED_RELOCATIONS_TXT_EXACT = ['RELA scan (whole file, .rela.dyn file range 0x6be8+0x163cc8, .rela.plt 0x16a8b0+0x1a10):', 'rela.dyn: addend hits for the window start 0x5f53f50: none', 'rela.plt: addend hits for the window start 0x5f53f50: none', '', 'In-window rip-relative references: none in 0x5f53f50', '(no rip-relative operand appears in the excerpt).', 'PLT calls in-window: nine to _ZdlPvm@plt (operator delete, size 0x30) at', '0x5f53ff2, 0x5f5400d, 0x5f54028, 0x5f5404d, 0x5f5406b, 0x5f54091,', '0x5f540b4, 0x5f540d4 and 0x5f540f6; no other PLT call.', 'Direct calls in-window: exactly one, the self-call at 0x5f53fe1.', 'Whole-file qword scan for 0x5f53f50 (8-byte little-endian): no occurrence.']

def relocations_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_TXT_EXACT else 'relocations.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if records_json_exact_mismatch(_exact_json.load(open(_exact_dir / 'records.json'))):
        raise AssertionError('records.json exact mismatch')
    if relocations_txt_exact_mismatch(open(_exact_dir / 'relocations.txt').read().splitlines()):
        raise AssertionError('relocations.txt exact mismatch')
    data = BINARY.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        return fail("binary digest mismatch")
    with open(REPO_ROOT / "provenance" / "artifacts.json") as fh:
        provenance = json.load(fh)
    if SHA256 not in json.dumps(provenance):
        return fail("provenance entry missing")

    manifest = PACKET_DIR / "MANIFEST.sha256"
    for line in manifest.read_text().splitlines():
        digest, name = line.split("  ", 1)
        blob = (PACKET_DIR / name).read_bytes()
        if hashlib.sha256(blob).hexdigest() != digest:
            return fail("manifest mismatch for %s" % name)

    for start, stop, name in WINDOWS:
        proc = subprocess.run(
            ["objdump", "-d", "--start-address=%s" % start,
             "--stop-address=%s" % stop, "work/hl-node-115.bin"],
            cwd=REPO_ROOT, capture_output=True, text=True,
        )
        if proc.returncode != 0:
            return fail("objdump failed for %s" % name)
        if proc.stdout != (PACKET_DIR / name).read_text():
            return fail("excerpt regeneration mismatch for %s" % name)

    for samples in (SAMPLES, GATE_SAMPLES):
        for address, expected in samples.items():
            raw = raw_at(data, address, len(expected) // 2).hex()
            if raw != expected:
                return fail("raw byte mismatch at %s: %s != %s"
                            % (hex(address), raw, expected))

    for address, (call_bytes, after_bytes) in CALL_SITES.items():
        raw = raw_at(data, address, 5).hex()
        if raw != call_bytes:
            return fail("call byte mismatch at %s" % hex(address))
        after = raw_at(data, address + 5, len(after_bytes) // 2).hex()
        if after != after_bytes:
            return fail("post-call mismatch at %s" % hex(address))
        rel = struct.unpack_from("<i", bytes.fromhex(call_bytes), 1)[0]
        if address + 5 + rel not in CALL_TARGETS:
            return fail("call target mismatch at %s" % hex(address))

    frames = (PACKET_DIR / "frames.txt").read_text().splitlines()
    if frames != EXPECTED_FRAMES:
        return fail("frames.txt mismatch")

    proc = subprocess.run(
        [sys.executable, str(PACKET_DIR / "census.py")],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        return fail("census.py failed")
    census = json.loads(proc.stdout)
    for target, expected in EXPECTED_CENSUS.items():
        got = census[target]
        for key, want in expected.items():
            if sorted(got[key]) != sorted(want):
                return fail("census mismatch for %s %s: %s != %s"
                            % (target, key, got[key], want))

    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "tests" / "test_recursive_teardown_115.py")],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        print(proc.stdout)
        print(proc.stderr, file=sys.stderr)
        return fail("model tests failed")
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
