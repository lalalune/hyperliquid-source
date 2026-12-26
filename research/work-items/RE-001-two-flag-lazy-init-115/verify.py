"""Verification for the RE-001-two-flag-lazy-init-115 packet.

Checks, in order: the work binary digest against provenance, the packet
manifest, verbatim excerpt regeneration, sampled instruction bytes
against a fresh objdump run and the raw binary (including three extra
gate instructions picked at random), the FDE records, the census, the
call-site and tail-jump raw bytes, and the model tests. Exits nonzero
on the first failure and prints ALL CHECKS PASSED only when every
check passes.

Run from the repository root:
  python3 research/work-items/RE-001-two-flag-lazy-init-115/verify.py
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
    0x605E8A0: "f30f1efa",        # endbr64 (variant entry)
    0x605E8A5: "807f1000",        # cmpb $0x0,0x10(%rdi) (flag10)
    0x605E8AE: "488b3b",          # mov (%rbx),%rdi (inner load)
    0x605E8B6: "807b1100",        # cmpb $0x0,0x11(%rbx) (flag11)
    0x605E8C0: "488b07",          # mov (%rdi),%rax (first qword)
    0x605E8D3: "e8b8bf0000",      # call callback 0x606a890
    0x605E8D8: "c6431101",        # movb $0x1,0x11(%rbx) (set flag11)
    0x605E8DD: "c3",              # ret (variant)
    0x605E8E0: "e87bffffff",      # call lazy-init 0x605e860
    0x605E8E5: "ebc7",            # jmp back to 0x605e8ae
    0x605E8F0: "f30f1efa",        # endbr64 (wrapper entry)
    0x605E8F8: "e8a3ffffff",      # call variant 0x605e8a0
    0x605E901: "c3",              # ret (wrapper)
    0x606A890: "f30f1efa",        # endbr64 (callback entry)
    0x606A895: "48837f2000",      # cmpq $0x0,0x20(%rdi)
    0x606A89F: "e8ccf8ffff",      # call 0x606a170
    0x606A8A8: "e9a3fdffff",      # jmp 0x606a650 (tail)
    0x606A8B0: "488b07",          # mov (%rdi),%rax
    0x606A8B8: "f048297710",      # lock sub %rsi,0x10(%rdi)
}
GATE_SAMPLES = {
    0x605E8C8: "48837f2000",      # cmpq $0x0,0x20(%rdi) (callback gate)
    0x605E8CF: "488b7308",        # mov 0x8(%rbx),%rsi (callback arg)
    0x606A8A4: "4889df",          # mov %rbx,%rdi (tail-jump setup)
}
# Call sites: (address, call bytes, bytes of the immediately following
# instruction).
CALL_SITES = {
    0x605E8E0: ("e87bffffff", "ebc7"),
    0x605E8D3: ("e8b8bf0000", "c6431101"),
    0x605E8F8: ("e8a3ffffff", "4883c408"),
    0x606A89F: ("e8ccf8ffff", "4889df"),
    0x5F10D5F: ("e83cdb1400", "4c8bad100d0000"),
    0x605CC5F: ("e83c1c0000", "498b9688080000"),
    0x5F10280: ("e86be61400", "488b442468"),
}
CALL_TARGETS = (0x605E860, 0x606A890, 0x605E8A0, 0x606A170, 0x605E8F0)
# Tail jumps: (address, jump bytes, target).
TAIL_SITES = {
    0x606A8A8: ("e9a3fdffff", 0x606A650),
    0x5F114B5: ("e936d41400", 0x605E8F0),
}
WINDOWS = [
    ("0x605e8a0", "0x605e8e7", "function_0x605e8a0.txt"),
    ("0x605e8f0", "0x605e902", "function_0x605e8f0.txt"),
    ("0x606a890", "0x606a8bf", "function_0x606a890.txt"),
]
EXPECTED_CENSUS = {
    "0x605e8a0": {"direct_calls": ["0x5f10d5f", "0x605cc5f", "0x605e8f8"],
                  "tail_jumps": [],
                  "qword_hits": [], "relative_addend_hits": [],
                  "qword_hits_whole_file": []},
    "0x605e8f0": {"direct_calls": ["0x5f10280"],
                  "tail_jumps": ["0x5f114b5"],
                  "qword_hits": [], "relative_addend_hits": [],
                  "qword_hits_whole_file": []},
    "0x606a890": {"direct_calls": ["0x605e8d3"],
                  "tail_jumps": [],
                  "qword_hits": [], "relative_addend_hits": [],
                  "qword_hits_whole_file": []},
    "0x605e860": {"direct_calls": ["0x5f14117", "0x605e8e0"],
                  "tail_jumps": [],
                  "qword_hits": [], "relative_addend_hits": [],
                  "qword_hits_whole_file": []},
    "0x606a170": {"direct_calls": ["0x606a89f"],
                  "tail_jumps": [],
                  "qword_hits": [], "relative_addend_hits": [],
                  "qword_hits_whole_file": []},
    "0x606a650": {"direct_calls": [],
                  "tail_jumps": ["0x606a8a8"],
                  "qword_hits": [], "relative_addend_hits": [],
                  "qword_hits_whole_file": []},
}
EXPECTED_FRAMES = [
    "pc=000000000605e8a0..000000000605e8e7",
    "pc=000000000605e8f0..000000000605e902",
    "pc=000000000606a890..000000000606a8bf",
]


def fail(msg):
    print("FAIL: %s" % msg, file=sys.stderr)
    return 1


EXPECTED_FRAMES_EXACT = ['00367860 0000000000000020 00367864 FDE cie=00000000 pc=000000000605e8a0..000000000605e8e7', '0075a32c 0000000000000018 0002a100 FDE cie=00730230 pc=000000000605e8f0..000000000605e902', '00368ddc 0000000000000018 00368de0 FDE cie=00000000 pc=000000000606a890..000000000606a8bf', 'The lazy-init callee 0x605e860 is mapped by #2244 (FDE at .eh_frame offset 0x367840, length 0x1c, CIE 0, pc 0x605e860..0x605e89e) and is not re-listed here.', 'Caller containing-function FDEs, confirmed from the same readelf frames dump: 0x5f10d40..0x5f11798 (variant direct caller 0x5f10d5f and wrapper tail jump 0x5f114b5), 0x605cc30..0x605cf73 (variant direct caller 0x605cc5f), 0x5f101b2..0x5f103e6 (wrapper direct caller 0x5f10280).']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'artifact': 'artifacts/node/115/hl-node', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'callback_records': [{'amount_arg': '[holder + 0x08] as passed by the variant', 'arm': '[object + 0x20] != 0', 'call': {'args': 'object', 'site': '0x606a89f', 'status': 'by_contract', 'target': '0x606a170'}, 'effect': 'no subtract; tail-jump follows', 'tail_jump': {'site': '0x606a8a8', 'status': 'by_contract', 'target': '0x606a650'}}, {'arm': '[object + 0x20] == 0 and [object] == 0', 'effect': 'no subtract; tail-jump follows', 'tail_jump': {'site': '0x606a8a8', 'status': 'by_contract', 'target': '0x606a650'}}, {'arm': '[object + 0x20] == 0 and [object] != 0', 'effect': 'lock sub amount, [object + 0x10] (atomic 64-bit subtract, wrapping)', 'site': '0x606a8b8', 'tail_jump': {'site': '0x606a8a8', 'status': 'by_contract', 'target': '0x606a650'}}, {'note': 'The callback has no ret of its own; every path ends in the tail jump to 0x606a650 with rdi = object'}], 'caller_records': [{'args': 'rdi = caller argument + 0x80 (lea at 0x5f10d4c, mov at 0x5f10d57, immediately before the call)', 'call_site': '0x5f10d5f', 'containing_function': '0x5f10d40..0x5f11798', 'return_test': 'none: the variant returns void', 'target': '0x605e8a0'}, {'args': 'rdi = qword at caller argument + 0x8e8, null-guarded (test at 0x605cc5a, je at 0x605cc5d skips the call when 0)', 'call_site': '0x605cc5f', 'containing_function': '0x605cc30..0x605cf73', 'return_test': 'none: the variant returns void', 'target': '0x605e8a0'}, {'args': 'forwarded unchanged', 'call_site': '0x605e8f8', 'containing_function': '0x605e8f0..0x605e902', 'note': "the wrapper's own call", 'return_test': 'none: the variant returns void', 'target': '0x605e8a0'}, {'args': 'rdi restored from stack slot 0x30(%rsp) immediately before the call', 'call_site': '0x5f10280', 'containing_function': '0x5f101b2..0x5f103e6', 'kind': 'direct_call', 'return_test': 'none: the wrapper returns void', 'target': '0x605e8f0'}, {'args': 'rdi = r12 (mov at 0x5f114a8); what r12 holds at that point is not pinned beyond that mov', 'call_site': '0x5f114b5', 'containing_function': '0x5f10d40..0x5f11798', 'kind': 'tail_jump', 'note': 'the same containing function also calls the variant directly at 0x5f10d5f', 'return_test': 'none: the wrapper returns void', 'target': '0x605e8f0'}], 'census': {'0x605e860': {'direct_calls': ['0x5f14117', '0x605e8e0'], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': []}, '0x605e8a0': {'direct_calls': ['0x5f10d5f', '0x605cc5f', '0x605e8f8'], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': []}, '0x605e8f0': {'direct_calls': ['0x5f10280'], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': ['0x5f114b5']}, '0x606a170': {'direct_calls': ['0x606a89f'], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': []}, '0x606a650': {'direct_calls': [], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': ['0x606a8a8']}, '0x606a890': {'direct_calls': ['0x605e8d3'], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': []}}, 'node': 115, 'task_id': 'RE-001', 'unknowns': ["Names/meanings of the holder fields, the two flags, the inner object's +0x20 field, and the callback's amount argument", "Internals of 0x606a170 and of the tail-jump target 0x606a650 (by contract only), and of the lazy-init's own callback 0x606a110 (mapped by #2244 only as a call site)", 'Caller internals beyond the call sites and their immediately preceding argument setup'], 'variant_records': [{'arg': 'holder object in rdi', 'field_cb_arg': '[holder + 0x08]', 'field_flag10': '[holder + 0x10]', 'field_flag11': '[holder + 0x11]', 'field_inner': '[holder]'}, {'arm': 'flag10 == 0 at entry', 'call': {'args': 'holder, unchanged', 'mapped_by': '#2244', 'site': '0x605e8e0', 'target': '0x605e860'}, 'effect': 'no early return; the second-flag logic always runs afterwards'}, {'arm': 'flag10 != 0 at entry', 'effect': 'lazy-init call skipped; second-flag logic runs directly'}, {'arm': 'inner null (after the lazy-init call, re-read)', 'effect': 'return at once, second flag untouched', 'site': '0x605e8b4'}, {'arm': 'inner non-null and flag11 != 0', 'effect': 'return at once, second flag untouched', 'site': '0x605e8ba'}, {'arm': 'inner non-null, flag11 == 0, and ([inner] != 0 or [inner + 0x20] != 0)', 'callback': {'args': 'inner, [holder + 0x08]', 'site': '0x605e8d3', 'target': '0x606a890'}, 'effect_after': 'second flag set to 1'}, {'arm': 'inner non-null, flag11 == 0, and [inner] == 0 and [inner + 0x20] == 0', 'effect': 'callback skipped, second flag still set to 1', 'site': '0x605e8d8'}], 'windows': [{'cie': '0x0', 'eh_frame_length': '0x20', 'eh_frame_offset': '0x367860', 'end': '0x605e8e7', 'excerpt': 'function_0x605e8a0.txt', 'name': 'variant', 'size_bytes': 71, 'start': '0x605e8a0'}, {'cie': '0x730230', 'eh_frame_length': '0x18', 'eh_frame_offset': '0x75a32c', 'end': '0x605e902', 'excerpt': 'function_0x605e8f0.txt', 'name': 'wrapper', 'size_bytes': 18, 'start': '0x605e8f0'}, {'cie': '0x0', 'eh_frame_length': '0x18', 'eh_frame_offset': '0x368ddc', 'end': '0x606a8bf', 'excerpt': 'function_0x606a890.txt', 'name': 'callback', 'size_bytes': 47, 'start': '0x606a890'}], 'work_binary': 'work/hl-node-115.bin', 'wrapper_records': [{'args': 'rdi forwarded unchanged', 'call_site': '0x605e8f8', 'name': 'variant', 'target': '0x605e8a0'}]}

def records_exact_mismatch(records):
    return None if records == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ['RELA scan (whole file, .rela.dyn file range 0x6be8+0x163cc8, .rela.plt 0x16a8b0+0x1a10):', 'rela.dyn: addend hits for the window starts 0x605e8a0, 0x605e8f0 and 0x606a890: none', 'rela.plt: addend hits for the same window starts: none', '', 'In-window rip-relative references: none in 0x605e8a0, 0x605e8f0 or 0x606a890.', 'No window uses %fs:0x28 (no stack canary in any of the three windows).', 'PLT calls in-window: none. Direct calls in-window: in 0x605e8a0, lazy-init 0x605e860 at 0x605e8e0 and callback 0x606a890 at 0x605e8d3; in 0x605e8f0, variant 0x605e8a0 at 0x605e8f8; in 0x606a890, 0x606a170 at 0x606a89f plus the tail jump to 0x606a650 at 0x606a8a8.', 'Whole-file qword scan for 0x605e8a0, 0x605e8f0 and 0x606a890 (8-byte little-endian): no occurrence of any.']

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

def main():
    if frames_exact_mismatch((PACKET_DIR / 'frames.txt').read_text().splitlines()):
        return fail('frames.txt exact mismatch')
    if records_exact_mismatch(json.loads((PACKET_DIR / 'records.json').read_text())):
        return fail('records.json exact mismatch')
    if relocations_exact_mismatch((PACKET_DIR / 'relocations.txt').read_text().splitlines()):
        return fail('relocations.txt exact mismatch')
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
    for addr, (jump_bytes, target) in TAIL_SITES.items():
        raw = data[addr - 0x1000:addr - 0x1000 + len(jump_bytes) // 2].hex()
        if raw != jump_bytes:
            return fail("tail-jump bytes mismatch at %#x" % addr)
    model = subprocess.run(
        [sys.executable,
         str(REPO_ROOT / "tests" / "test_two_flag_lazy_init_115.py")],
        cwd=REPO_ROOT, capture_output=True, text=True)
    if model.returncode != 0 or "ALL TESTS PASSED" not in model.stdout:
        return fail("model tests failed: %s%s"
                    % (model.stdout, model.stderr))
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
