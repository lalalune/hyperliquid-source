"""Verification for the RE-001-rdx-getters-115 packet.

Checks, in order: the work binary digest against provenance, the packet
manifest, verbatim excerpt regeneration, sampled instruction bytes
against a fresh objdump run and the raw binary (including three extra
gate instructions picked at random), the FDE records, the census, the
call-site raw bytes, and the model tests. Exits nonzero on the first
failure and prints ALL CHECKS PASSED only when every check passes.

Run from the repository root:
  python3 research/work-items/RE-001-rdx-getters-115/verify.py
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
SAMPLES = {
    0x5EEB6C0: "f30f1efa",        # endbr64 (getter C entry)
    0x5EEB6C5: "4889d7",          # mov %rdx,%rdi (obj forwarded)
    0x5EEB6CB: "e880fef5ff",      # call leaf 0x5e4b550
    0x5EEB6D0: "488903",          # mov %rax,(%rbx) (store to *out)
    0x5EEB6D9: "c3",              # ret (getter C)
    0x5EEB6E0: "f30f1efa",        # endbr64 (getter D entry)
    0x5EEB6EB: "e870fef5ff",      # call leaf 0x5e4b560
    0x5EEB6F9: "c3",              # ret (getter D)
    0x5EEB700: "f30f1efa",        # endbr64 (getter E entry)
    0x5EEB706: "8b8a04110000",    # mov 0x1104(%rdx),%ecx (count)
    0x5EEB710: "488b8228110000",  # mov 0x1128(%rdx),%rax (pointer)
    0x5EEB71F: "c3",              # ret (getter E)
    0x5EEB720: "f30f1efa",        # endbr64 (getter F entry)
    0x5EEB725: "488dba00110000",  # lea 0x1100(%rdx),%rdi
    0x5EEB72F: "e8dcde0d00",      # call leaf 0x5fc9610
    0x5EEB734: "0fb6c0",          # movzbl %al,%eax (mask the raw leaf return)
    0x5EEB740: "c3",              # ret (getter F)
    0x5E4B550: "f30f1efa",        # endbr64 (leaf550 entry)
    0x5E4B554: "488b4768",        # mov 0x68(%rdi),%rax
    0x5E4B558: "488b80e0000000",  # mov 0xe0(%rax),%rax
    0x5E4B55F: "c3",              # ret (leaf550)
    0x5E4B560: "f30f1efa",        # endbr64 (leaf560 entry)
    0x5E4B576: "e8159e2800",      # call refresh 0x60d5390
    0x5E4B57B: "488b03",          # mov (%rbx),%rax (first node)
    0x5E4B583: "488b4010",        # mov 0x10(%rax),%rax (payload)
    0x5E4B590: "48c7c0ffffffff",  # mov $-1,%rax (empty list)
    0x5E4B598: "c3",              # ret (leaf560)
    0x5FC9610: "f30f1efa",        # endbr64 (leaf610 entry)
    0x5FC9614: "8b07",            # mov (%rdi),%eax
    0x5FC9616: "85c0",            # test %eax,%eax
    0x5FC961B: "c3",              # ret (leaf610)
}
GATE_SAMPLES = {
    0x5EEB70E: "7e07",            # jle (count <= 0 arm)
    0x5E4B581: "740d",            # je (empty-list arm)
    0x5FC9618: "0f9fc0",          # setg %al (low byte only)
}
# Call sites: (address, call bytes, bytes of the immediately following
# instruction).
CALL_SITES = {
    0x5EEB6CB: ("e880fef5ff", "488903"),
    0x5EEB6EB: ("e870fef5ff", "488903"),
    0x5EEB72F: ("e8dcde0d00", "0fb6c0"),
}
WINDOWS = [
    ("0x5eeb6c0", "0x5eeb6da", "function_0x5eeb6c0.txt"),
    ("0x5eeb6e0", "0x5eeb6fa", "function_0x5eeb6e0.txt"),
    ("0x5eeb700", "0x5eeb720", "function_0x5eeb700.txt"),
    ("0x5eeb720", "0x5eeb741", "function_0x5eeb720.txt"),
    ("0x5e4b550", "0x5e4b560", "function_0x5e4b550.txt"),
    ("0x5e4b560", "0x5e4b599", "function_0x5e4b560.txt"),
    ("0x5fc9610", "0x5fc961c", "function_0x5fc9610.txt"),
]
EXPECTED_CENSUS = {
    "0x5eeb6c0": {"direct_calls": [],
                  "tail_jumps": [],
                  "qword_hits": [], "relative_addend_hits": [],
                  "qword_hits_whole_file": []},
    "0x5eeb6e0": {"direct_calls": [],
                  "tail_jumps": [],
                  "qword_hits": [], "relative_addend_hits": [],
                  "qword_hits_whole_file": []},
    "0x5eeb700": {"direct_calls": [],
                  "tail_jumps": [],
                  "qword_hits": [], "relative_addend_hits": [],
                  "qword_hits_whole_file": []},
    "0x5eeb720": {"direct_calls": [],
                  "tail_jumps": [],
                  "qword_hits": [], "relative_addend_hits": [],
                  "qword_hits_whole_file": []},
    "0x5e4b550": {"direct_calls": ["0x5dd1aff", "0x5e4ef75",
                                   "0x5e697f0", "0x5eeb6cb"],
                  "tail_jumps": [],
                  "qword_hits": [], "relative_addend_hits": [],
                  "qword_hits_whole_file": []},
    "0x5e4b560": {"direct_calls": ["0x5e4eec1", "0x5eeb6eb"],
                  "tail_jumps": [],
                  "qword_hits": [], "relative_addend_hits": [],
                  "qword_hits_whole_file": []},
    "0x5fc9610": {"direct_calls": ["0x5d8bf39", "0x5dd5f7b",
                                   "0x5de0057", "0x5de1baf",
                                   "0x5dfcec9", "0x5dfdef0",
                                   "0x5e872f5", "0x5e8732b",
                                   "0x5e87aa1", "0x5e8e84d",
                                   "0x5ecc429", "0x5eeb72f"],
                  "tail_jumps": [],
                  "qword_hits": [], "relative_addend_hits": [],
                  "qword_hits_whole_file": []},
}
EXPECTED_FRAMES = [
    "pc=0000000005eeb6c0..0000000005eeb6da",
    "pc=0000000005eeb6e0..0000000005eeb6fa",
    "pc=0000000005eeb700..0000000005eeb720",
    "pc=0000000005eeb720..0000000005eeb741",
    "pc=0000000005e4b550..0000000005e4b560",
    "pc=0000000005e4b560..0000000005e4b599",
    "pc=0000000005fc9610..0000000005fc961c",
]


def fail(msg):
    print("FAIL: %s" % msg, file=sys.stderr)
    return 1


EXPECTED_FRAMES_EXACT = ['00357094 0000000000000018 00357098 FDE cie=00000000 pc=0000000005eeb6c0..0000000005eeb6da', '003570b0 0000000000000018 003570b4 FDE cie=00000000 pc=0000000005eeb6e0..0000000005eeb6fa', '003570cc 0000000000000010 003570d0 FDE cie=00000000 pc=0000000005eeb700..0000000005eeb720', '003570e0 0000000000000018 003570e4 FDE cie=00000000 pc=0000000005eeb720..0000000005eeb741', '00352820 0000000000000010 00352824 FDE cie=00000000 pc=0000000005e4b550..0000000005e4b560', '00352834 000000000000001c 00352838 FDE cie=00000000 pc=0000000005e4b560..0000000005e4b599', '003614a8 0000000000000010 003614ac FDE cie=00000000 pc=0000000005fc9610..0000000005fc961c', "Caller containing-function FDEs, confirmed from the same readelf frames dump (sites only; these functions' internals were not read): 0x5e4b550 call sites 0x5dd1aff in 0x5dd0dd0..0x5dd3521, 0x5e4ef75 in 0x5e4ee50..0x5e505b2, 0x5e697f0 in 0x5e68fd0..0x5e6b82a; 0x5e4b560 call site 0x5e4eec1 in 0x5e4ee50..0x5e505b2 (the same function that calls 0x5e4b550 at 0x5e4ef75); 0x5fc9610 call sites 0x5d8bf39 in 0x5d8bea0..0x5d8c97a, 0x5dd5f7b in 0x5dd5f60..0x5dd5fc1, 0x5de0057 in 0x5ddf430..0x5de0afe, 0x5de1baf in 0x5de1000..0x5de251d, 0x5dfcec9 in 0x5dfcea0..0x5dfcfb6, 0x5dfdef0 in 0x5dfdec0..0x5dfdf17, 0x5e872f5 and 0x5e8732b in 0x5e87160..0x5e87935, 0x5e87aa1 in 0x5e87a70..0x5e87d5e, 0x5e8e84d in 0x5e8e4a0..0x5e8ee70, 0x5ecc429 in 0x5ecc400..0x5ecc45e."]

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'artifact': 'artifacts/node/115/hl-node', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'callee_records': [{'arm': 'no null check anywhere; a null object or null slot pointer faults', 'effect': 'return [[obj + 0x68] + 0xe0]', 'name': 'leaf550', 'site': '0x5e4b554', 'start': '0x5e4b550'}, {'arm': 'first node equals the head itself (empty list)', 'effect': 'return 0xffffffffffffffff (signed -1)', 'refresh': '0x60d5390 called with obj + 0x700 first, by contract, return ignored', 'site': '0x5e4b590', 'start': '0x5e4b560'}, {'arm': 'first node differs from the head', 'effect': 'return [first + 0x10], where first = [obj + 0x1260]', 'refresh': '0x60d5390 called with obj + 0x700 first, by contract, return ignored', 'site': '0x5e4b583', 'start': '0x5e4b560'}, {'arm': 'signed 32-bit value at [arg] > 0', 'effect': "low byte of the raw return is 1; the upper 24 bits of eax keep the loaded value's bits (see README: the leaf does not zero them)", 'note': 'callers that need a clean 0/1 mask with movzbl, as getter 0x5eeb720 does', 'site': '0x5fc9618', 'start': '0x5fc9610'}, {'arm': 'signed 32-bit value at [arg] <= 0', 'effect': "low byte of the raw return is 0; the upper 24 bits of eax keep the loaded value's bits", 'note': 'callers that need a clean 0/1 mask with movzbl, as getter 0x5eeb720 does', 'site': '0x5fc9618', 'start': '0x5fc9610'}], 'caller_records': [{'args': "rdi = the getter's rdx argument, unchanged; return stored to *out, return value ignored", 'call_site': '0x5dd1aff', 'containing_function': '0x5dd0dd0..0x5dd3521', 'note': 'internals not read; site only', 'target': '0x5e4b550'}, {'args': "rdi = the caller's object argument (not further pinned); return stored or tested inside the caller (not read)", 'call_site': '0x5e4ef75', 'containing_function': '0x5e4ee50..0x5e505b2', 'note': 'internals not read; site only', 'target': '0x5e4b550'}, {'args': 'not pinned beyond the call site', 'call_site': '0x5e697f0', 'containing_function': '0x5e68fd0..0x5e6b82a', 'note': 'internals not read; site only', 'target': '0x5e4b550'}, {'args': "rdi = the getter's rdx argument, unchanged", 'call_site': '0x5eeb6cb', 'containing_function': '0x5eeb6c0..0x5eeb6da', 'mapped_by': 'this packet', 'note': 'getter C; stores the leaf result to *out and returns 1', 'target': '0x5e4b550'}, {'args': 'not pinned beyond the call site', 'call_site': '0x5e4eec1', 'containing_function': '0x5e4ee50..0x5e505b2', 'note': 'internals not read; site only; the same function also calls 0x5e4b550 at 0x5e4ef75', 'target': '0x5e4b560'}, {'args': "rdi = the getter's rdx argument, unchanged", 'call_site': '0x5eeb6eb', 'containing_function': '0x5eeb6e0..0x5eeb6fa', 'mapped_by': 'this packet', 'note': 'getter D; stores the leaf result to *out and returns 1', 'target': '0x5e4b560'}, {'args': 'not pinned beyond the call sites', 'call_site': '0x5d8bf39', 'containing_function': '0x5d8bea0..0x5d8c97a', 'note': 'internals not read; site only', 'target': '0x5fc9610'}, {'args': 'not pinned beyond the call sites', 'call_site': '0x5dd5f7b', 'containing_function': '0x5dd5f60..0x5dd5fc1', 'note': 'internals not read; site only', 'target': '0x5fc9610'}, {'args': 'not pinned beyond the call sites', 'call_site': '0x5de0057', 'containing_function': '0x5ddf430..0x5de0afe', 'note': 'internals not read; site only', 'target': '0x5fc9610'}, {'args': 'not pinned beyond the call sites', 'call_site': '0x5de1baf', 'containing_function': '0x5de1000..0x5de251d', 'note': 'internals not read; site only', 'target': '0x5fc9610'}, {'args': 'not pinned beyond the call sites', 'call_site': '0x5dfcec9', 'containing_function': '0x5dfcea0..0x5dfcfb6', 'note': 'internals not read; site only', 'target': '0x5fc9610'}, {'args': 'not pinned beyond the call sites', 'call_site': '0x5dfdef0', 'containing_function': '0x5dfdec0..0x5dfdf17', 'note': 'internals not read; site only', 'target': '0x5fc9610'}, {'args': 'not pinned beyond the call sites', 'call_site': '0x5e872f5', 'containing_function': '0x5e87160..0x5e87935', 'note': 'internals not read; site only', 'target': '0x5fc9610'}, {'args': 'not pinned beyond the call sites', 'call_site': '0x5e8732b', 'containing_function': '0x5e87160..0x5e87935', 'note': 'internals not read; site only', 'target': '0x5fc9610'}, {'args': 'not pinned beyond the call sites', 'call_site': '0x5e87aa1', 'containing_function': '0x5e87a70..0x5e87d5e', 'note': 'internals not read; site only', 'target': '0x5fc9610'}, {'args': 'not pinned beyond the call sites', 'call_site': '0x5e8e84d', 'containing_function': '0x5e8e4a0..0x5e8ee70', 'note': 'internals not read; site only', 'target': '0x5fc9610'}, {'args': 'not pinned beyond the call sites', 'call_site': '0x5ecc429', 'containing_function': '0x5ecc400..0x5ecc45e', 'note': 'internals not read; site only', 'target': '0x5fc9610'}, {'args': "rdi = the getter's rdx argument + 0x1100; the getter masks the raw return with movzbl before storing", 'call_site': '0x5eeb72f', 'containing_function': '0x5eeb720..0x5eeb741', 'mapped_by': 'this packet', 'note': 'getter F; stores the masked 0/1 to *out and returns 1', 'target': '0x5fc9610'}], 'census': {'0x5e4b550': {'direct_calls': ['0x5dd1aff', '0x5e4ef75', '0x5e697f0', '0x5eeb6cb'], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': []}, '0x5e4b560': {'direct_calls': ['0x5e4eec1', '0x5eeb6eb'], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': []}, '0x5eeb6c0': {'direct_calls': [], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': []}, '0x5eeb6e0': {'direct_calls': [], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': []}, '0x5eeb700': {'direct_calls': [], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': []}, '0x5eeb720': {'direct_calls': [], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': []}, '0x5fc9610': {'direct_calls': ['0x5d8bf39', '0x5dd5f7b', '0x5de0057', '0x5de1baf', '0x5dfcec9', '0x5dfdef0', '0x5e872f5', '0x5e8732b', '0x5e87aa1', '0x5e8e84d', '0x5ecc429', '0x5eeb72f'], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': []}}, 'getter_records': [{'arg_shape': '(outer, out, obj): rdi = outer, IGNORED; rsi = out; rdx = obj', 'callee': '0x5e4b550 with obj unchanged', 'effect': '*out = [[obj + 0x68] + 0xe0]; return 1 unconditionally', 'name': 'getter_C', 'start': '0x5eeb6c0'}, {'arg_shape': '(outer, out, obj): rdi = outer, IGNORED; rsi = out; rdx = obj', 'callee': '0x5e4b560 with obj unchanged', 'effect': '*out = leaf560(obj); return 1 unconditionally', 'name': 'getter_D', 'start': '0x5eeb6e0'}, {'arg_shape': '(outer, out, obj): rdi = outer, IGNORED; rsi = out; rdx = obj', 'callee': 'none (inline)', 'effect': 'count = signed 32-bit [obj + 0x1104]; *out = [obj + 0x1128] if count > 0 else 0; return 1 unconditionally', 'name': 'getter_E', 'start': '0x5eeb700'}, {'arg_shape': '(outer, out, obj): rdi = outer, IGNORED; rsi = out; rdx = obj', 'callee': '0x5fc9610 with obj + 0x1100, masked with movzbl', 'effect': '*out = 1 iff signed 32-bit [obj + 0x1100] > 0 else 0; return 1 unconditionally', 'name': 'getter_F', 'start': '0x5eeb720'}], 'node': 115, 'task_id': 'RE-001', 'unknowns': ['Names/meanings of the outer object, the rdx object, and the fields at +0x68/+0xe0, +0x700/+0x1260/+0x10, and +0x1100/+0x1104/+0x1128', 'What the by-contract refresh 0x60d5390 does to obj + 0x700', 'Internals of the non-getter callers of the three leaves beyond their call sites', 'What the neighbouring getters 0x5eeb610/0x5eeb630/0x5eeb650/0x5eeb670/0x5eeb6a0 read (their callees were not mapped here)'], 'windows': [{'cie': '0x0', 'eh_frame_length': '0x18', 'eh_frame_offset': '0x357094', 'end': '0x5eeb6da', 'excerpt': 'function_0x5eeb6c0.txt', 'name': 'getter_C', 'size_bytes': 26, 'start': '0x5eeb6c0'}, {'cie': '0x0', 'eh_frame_length': '0x18', 'eh_frame_offset': '0x3570b0', 'end': '0x5eeb6fa', 'excerpt': 'function_0x5eeb6e0.txt', 'name': 'getter_D', 'size_bytes': 26, 'start': '0x5eeb6e0'}, {'cie': '0x0', 'eh_frame_length': '0x10', 'eh_frame_offset': '0x3570cc', 'end': '0x5eeb720', 'excerpt': 'function_0x5eeb700.txt', 'name': 'getter_E', 'size_bytes': 32, 'start': '0x5eeb700'}, {'cie': '0x0', 'eh_frame_length': '0x18', 'eh_frame_offset': '0x3570e0', 'end': '0x5eeb741', 'excerpt': 'function_0x5eeb720.txt', 'name': 'getter_F', 'size_bytes': 33, 'start': '0x5eeb720'}, {'cie': '0x0', 'eh_frame_length': '0x10', 'eh_frame_offset': '0x352820', 'end': '0x5e4b560', 'excerpt': 'function_0x5e4b550.txt', 'name': 'leaf550', 'size_bytes': 16, 'start': '0x5e4b550'}, {'cie': '0x0', 'eh_frame_length': '0x1c', 'eh_frame_offset': '0x352834', 'end': '0x5e4b599', 'excerpt': 'function_0x5e4b560.txt', 'name': 'leaf560', 'size_bytes': 57, 'start': '0x5e4b560'}, {'cie': '0x0', 'eh_frame_length': '0x10', 'eh_frame_offset': '0x3614a8', 'end': '0x5fc961c', 'excerpt': 'function_0x5fc9610.txt', 'name': 'leaf610', 'size_bytes': 12, 'start': '0x5fc9610'}], 'work_binary': 'work/hl-node-115.bin'}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ['RELA scan (whole file, .rela.dyn file range 0x6be8+0x163cc8, .rela.plt 0x16a8b0+0x1a10):', 'rela.dyn: addend hits for the window starts 0x5eeb6c0, 0x5eeb6e0, 0x5eeb700, 0x5eeb720, 0x5e4b550, 0x5e4b560 and 0x5fc9610: none', 'rela.plt: addend hits for the same window starts: none', '', 'In-window rip-relative references: none in any of the seven windows.', 'No window uses %fs:0x28 (no stack canary in any window).', 'PLT calls in-window: none. Direct calls in-window: in 0x5eeb6c0, 0x5e4b550 at 0x5eeb6cb; in 0x5eeb6e0, 0x5e4b560 at 0x5eeb6eb; in 0x5eeb720, 0x5fc9610 at 0x5eeb72f; in 0x5e4b560, 0x60d5390 at 0x5e4b576 (by contract, return ignored); in 0x5eeb700, none.', 'Whole-file qword scan for all seven window starts (8-byte little-endian): no occurrence of any.']

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

def main():
    _exact_dir = Path(__file__).resolve().parent
    if frames_exact_mismatch(open(_exact_dir / 'frames.txt').read().splitlines()):
        raise AssertionError('frames.txt exact mismatch')
    if records_exact_mismatch(json.load(open(_exact_dir / 'records.json'))):
        raise AssertionError('records.json exact mismatch')
    if relocations_exact_mismatch(open(_exact_dir / 'relocations.txt').read().splitlines()):
        raise AssertionError('relocations.txt exact mismatch')
    data = BINARY.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        return fail("work binary digest mismatch")
    prov = json.loads((REPO_ROOT / "provenance" / "artifacts.json")
                      .read_text())
    digests = {f["path"]: f["sha256"] for f in prov["files"]}
    if digests.get("artifacts/node/115/hl-node") != SHA256:
        return fail("provenance digest mismatch")
    manifest = (PACKET_DIR / "MANIFEST.sha256").read_text().splitlines()
    import hashlib as _h
    for line in manifest:
        digest, name = line.split("  ", 1)
        if _h.sha256((PACKET_DIR / name).read_bytes()).hexdigest() != digest:
            return fail("manifest mismatch for %s" % name)
    for start, stop, name in WINDOWS:
        proc = subprocess.run(
            ["objdump", "-d", "--start-address=%s" % start,
             "--stop-address=%s" % stop, "work/hl-node-115.bin"],
            cwd=REPO_ROOT, capture_output=True, text=True)
        if proc.returncode != 0:
            return fail("objdump failed for %s" % name)
        if proc.stdout != (PACKET_DIR / name).read_text():
            return fail("excerpt %s is not verbatim" % name)
    for addr, expected in list(SAMPLES.items()) + list(GATE_SAMPLES.items()):
        raw = data[addr - 0x1000:addr - 0x1000 + len(expected) // 2].hex()
        if raw != expected:
            return fail("sample bytes mismatch at %#x: %s != %s"
                        % (addr, raw, expected))
    frames = (PACKET_DIR / "frames.txt").read_text()
    for frag in EXPECTED_FRAMES:
        if frag not in frames:
            return fail("frames.txt missing %s" % frag)
    records = json.loads((PACKET_DIR / "records.json").read_text())
    if records["census"] != EXPECTED_CENSUS:
        return fail("records census mismatch")
    census_out = subprocess.run(
        [sys.executable, str(PACKET_DIR / "census.py")],
        cwd=REPO_ROOT, capture_output=True, text=True)
    if census_out.returncode != 0:
        return fail("census.py failed: %s" % census_out.stderr)
    if json.loads(census_out.stdout) != EXPECTED_CENSUS:
        return fail("live census mismatch")
    for addr, (call_bytes, next_bytes) in CALL_SITES.items():
        raw = data[addr - 0x1000:addr - 0x1000 + len(call_bytes) // 2].hex()
        if raw != call_bytes:
            return fail("call bytes mismatch at %#x" % addr)
        nxt = data[addr - 0x1000 + len(call_bytes) // 2:
                   addr - 0x1000 + len(call_bytes) // 2
                   + len(next_bytes) // 2].hex()
        if nxt != next_bytes:
            return fail("following bytes mismatch at %#x" % addr)
    model = subprocess.run(
        [sys.executable,
         str(REPO_ROOT / "tests" / "test_rdx_getters_115.py")],
        cwd=REPO_ROOT, capture_output=True, text=True)
    if model.returncode != 0 or "ALL TESTS PASSED" not in model.stdout:
        return fail("model tests failed: %s%s"
                    % (model.stdout, model.stderr))
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
