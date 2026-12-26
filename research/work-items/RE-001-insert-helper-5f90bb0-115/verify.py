"""Verification for the RE-001-insert-helper-5f90bb0-115 packet.

Checks, in order: the work binary digest against provenance, the packet
manifest, verbatim excerpt regeneration, sampled instruction bytes
against a fresh objdump run and the raw binary (including three extra
gate instructions picked at random), the FDE records, the census, and
the model tests. Exits nonzero on the first failure and prints
ALL CHECKS PASSED only when every check passes.

Run from the repository root:
  python3 research/work-items/RE-001-insert-helper-5f90bb0-115/verify.py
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
WINDOWS = [
    ("0x5f90bb0", "0x5f90d72", "function_0x5f90bb0.txt"),
    ("0x5f90b86", "0x5f90bb0", "function_0x5f90b86.txt"),
    ("0x5da04d0", "0x5da060d", "function_0x5da04d0.txt"),
]

# (address, expected raw bytes) sampled from the verbatim excerpts.
# File offset = virtual address - 0x1000 for the .text section.
SAMPLES = {
    0x5F90BB0: "4156",              # push %r14 (helper entry)
    0x5F90BC2: "4c8b26",            # mov (%rsi),%r12 (key from holder)
    0x5F90BD5: "48837f1800",        # cmpq $0,0x18(%rdi) (element count)
    0x5F90BE9: "48f7f7",            # div %rdi (bucket index)
    0x5F90BF0: "4c8b04d0",          # mov (%rax,%rdx,8),%r8 (bucket slot)
    0x5F90C81: "e84a014600",        # call operator new (PLT)
    0x5F90C92: "48c70000000000",    # movq $0,(%rax) (node next = 0)
    0x5F90CB1: "e83a024600",        # call _M_need_rehash (PLT)
    0x5F90CD9: "4883451801",        # addq $1,0x18(%rbp) (count += 1)
    0x5F90D16: "e8b5f7e0ff",        # call rehash body 0x5da04d0
    0x5F90D51: "48891cd6",          # mov %rbx,(%rsi,%rdx,8) (slot fixup)
    0x5F90D66: "f30f1efa",          # endbr64 (landing pad)
    0x5F90D6D: "e914feffff",        # jmp shared cleanup 0x5f90b86
    0x5F90B86: "be10000000",        # mov $0x10,%esi (cleanup entry)
    0x5F90B8E: "e8ed014600",        # call sized operator delete (PLT)
    0x5F90BA6: "e8a5fe4500",        # call _Unwind_Resume (PLT)
    0x5DA04D0: "f30f1efa",          # endbr64 (rehash entry)
    0x5DA0509: "e8c2086500",        # call operator new (array)
    0x5DA0519: "e872056500",        # call memset (zero the array)
    0x5DA059D: "e8de076500",        # call sized operator delete (old array)
}
# Three extra gate instructions picked at random from the excerpts.
GATE_SAMPLES = {
    0x5F90CFC: "4c396308",          # cmp %r12,0x8(%rbx) (scan key compare)
    0x5F90CA9: "488b4528",          # mov 0x28(%rbp),%rax (save next_resize)
    0x5DA05F0: "48894528",          # mov %rax,0x28(%rbp) (catch restore)
}
EXPECTED_FRAMES = {
    "0x5f90bb0": ("0074a43c", "0000000000000044"),
    "0x5f90b86": ("0074a484", "0000000000000020"),
    "0x5da04d0": ("007364a0", "000000000000003c"),
    "0x5da0640": ("007364e0", "0000000000000044"),
}


EXPECTED_FRAMES_EXACT = ['007364a0 000000000000003c 00006274 FDE cie=00730230 pc=0000000005da04d0..0000000005da060d', '007364e0 0000000000000044 000062b4 FDE cie=00730230 pc=0000000005da0640..0000000005da0802', '0074a43c 0000000000000044 0001a210 FDE cie=00730230 pc=0000000005f90bb0..0000000005f90d72', '0074a484 0000000000000020 0001a258 FDE cie=00730230 pc=0000000005f90b86..0000000005f90bb0']


def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'artifact': 'artifacts/node/115/hl-node', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'branch_sites': [{'containing_window': '0x5f90bb0', 'kind': 'conditional jump (element count zero: enter linear-scan find phase)', 'site': '0x5f90bda', 'target': '0x5f90c60'}, {'containing_window': '0x5f90bb0', 'kind': 'conditional jump (bucket slot empty: insert)', 'site': '0x5f90bfd', 'target': '0x5f90c7c'}, {'containing_window': '0x5f90bb0', 'kind': 'conditional jump (key match in bucket chain)', 'site': '0x5f90c09', 'target': '0x5f90c2f'}, {'containing_window': '0x5f90bb0', 'kind': 'conditional jump (bucket chain ended: insert)', 'site': '0x5f90c11', 'target': '0x5f90c7c'}, {'containing_window': '0x5f90bb0', 'kind': 'conditional jump (next node belongs to another bucket: insert)', 'site': '0x5f90c25', 'target': '0x5f90c7c'}, {'containing_window': '0x5f90bb0', 'kind': 'conditional jump (defensive null test of the matched node)', 'site': '0x5f90c37', 'target': '0x5f90c7c'}, {'containing_window': '0x5f90bb0', 'kind': 'conditional jump (stack canary mismatch)', 'site': '0x5f90c4a', 'target': '0x5f90d61'}, {'containing_window': '0x5f90bb0', 'kind': 'conditional jump (zero count but non-empty list: scan)', 'site': '0x5f90c67', 'target': '0x5f90cfc'}, {'containing_window': '0x5f90bb0', 'kind': 'direct call (operator new, PLT)', 'site': '0x5f90c81', 'target': '0x63f0dd0'}, {'containing_window': '0x5f90bb0', 'kind': 'direct call (_Prime_rehash_policy::_M_need_rehash, PLT)', 'site': '0x5f90cb1', 'target': '0x63f0ef0'}, {'containing_window': '0x5f90bb0', 'kind': 'conditional jump (rehash required)', 'site': '0x5f90cbb', 'target': '0x5f90d10'}, {'containing_window': '0x5f90bb0', 'kind': 'conditional jump (bucket slot empty: link as new list head)', 'site': '0x5f90ccb', 'target': '0x5f90d37'}, {'containing_window': '0x5f90bb0', 'kind': 'direct call (rehash body)', 'site': '0x5f90d16', 'target': '0x5da04d0'}, {'containing_window': '0x5f90bb0', 'kind': 'conditional jump (bucket slot taken after rehash: link after predecessor)', 'site': '0x5f90d35', 'target': '0x5f90ccd'}, {'containing_window': '0x5f90bb0', 'kind': 'direct call (__stack_chk_fail, PLT)', 'site': '0x5f90d61', 'target': '0x63f0d70'}, {'containing_window': '0x5f90bb0', 'kind': 'tail jump from the landing pad into the shared cleanup block', 'site': '0x5f90d6d', 'target': '0x5f90b86'}], 'by_contract_callees': [{'address': '0x5da04d0', 'pinned': 'called only at 0x5f90d16 with (table, new bucket count, &saved next_resize); success path modelled in tools/insert_helper_5f90bb0_115.py and executed byte-for-byte in the differential harness; on exception it restores [table + 0x28] from the saved-state pointer and rethrows (catch block at 0x5da05e0); seven direct call sites file-wide, the other six belong to sibling table instantiations and are not claimed', 'role': 'rehash body'}, {'address': '0x63f0ef0', 'pinned': 'external libstdc++ _Prime_rehash_policy::_M_need_rehash; arguments (policy = table + 0x20, bucket count, element count, 1); the caller consumes al (grow?) and rdx (new count) and the callee may update [policy + 0x8] (next_resize); the algorithm is pinned from the runtime library: probed on a 3,500-case grid against the host libstdc++ symbol of the same mangled name with 0 mismatches, and the differential harness decides every call through that same host symbol', 'role': 'rehash policy decision (PLT)'}, {'address': '0x63f0dd0', 'pinned': 'allocates the 16-byte node; a throw from this allocation has no landing pad in this frame (the LSDA call-site row for 0x5f90c81..0x5f90c86 names no pad), so nothing is cleaned up here', 'role': 'operator new (PLT)'}, {'address': '0x63f0d80', 'pinned': 'frees the freshly allocated node (rbx, size 0x10) on the exception cleanup path, inside the shared block at 0x5f90b86', 'role': 'sized operator delete (PLT)'}, {'address': '0x63f0d70', 'pinned': 'called at 0x5f90d61 (and at 0x5f90bab inside the cleanup block) when the stack canary check fails', 'role': '__stack_chk_fail (PLT)'}, {'address': '0x63f0a50', 'pinned': 'resumes unwinding with the exception object (rbp) at the end of the shared cleanup block 0x5f90b86', 'role': '_Unwind_Resume (PLT)'}], 'census': {'0x5da04d0': {'direct_calls': ['0x5da07a6', '0x5dee099', '0x5e2d3dc', '0x5ec7964', '0x5f4dab6', '0x5f90d16', '0x5fa5732'], 'qword_hits_text': [], 'qword_hits_whole_file': [], 'relative_addends': [], 'tail_jumps': []}, '0x5da0640': {'direct_calls': ['0x5da0e6e', '0x5da17cb'], 'qword_hits_text': [], 'qword_hits_whole_file': [], 'relative_addends': [], 'tail_jumps': []}, '0x5f90bb0': {'direct_calls': ['0x5f90f9c', '0x5f91217'], 'qword_hits_text': [], 'qword_hits_whole_file': [], 'relative_addends': [], 'tail_jumps': []}}, 'entry_path': 'two direct calls file-wide (0x5f90f9c inside walk 0x5f90da0 and 0x5f91217 inside getter window 0x5f91010..0x5f91253); 0 tail jumps, 0 qword references, 0 RELATIVE addends; both callers ignore the returned pair', 'question': "What does the insert helper at 0x5f90bb0, left open as 'rehash internals' by RE-001-distinct-key-sum-115, do end to end: its two find phases, its insert linking, its rehash trigger, its result pair and its exception cleanup?", 'semantics': "insert(table, holder): key = [holder]; if [table + 0x18] (element count) is non-zero, find by bucket chain: b = key % [table + 0x8] (unsigned), pred = buckets[b]; if pred is set, walk the chain from pred's next node while each following node still hashes to b, returning (node, false) on a key match at [node + 0x8]; if the count is zero, find by a linear scan of the whole list from [table + 0x10], returning (node, false) on a match, with b computed only afterwards. On a miss: allocate a 16-byte node (next = 0, [node + 0x8] = [holder]), save [table + 0x28], ask _M_need_rehash(policy = table + 0x20, bucket count, element count, 1); if it answers grow, call the rehash body 0x5da04d0 (table, new count, &saved) and recompute b; then link: if buckets[b] is set, insert the node after that predecessor (predecessor's next becomes the node, node's next becomes the old successor); else make the node the new list head, set buckets[old head's bucket] to the node when a head existed, and set buckets[b] to the before-begin slot (table + 0x10). Increment the element count and return (node, true). The stack canary is checked before every return. On exception from the need_rehash/rehash call range (LSDA row 0x5f90cb1..0x5f90d1b) the landing pad at 0x5f90d66 jumps to the shared cleanup block 0x5f90b86, which deletes the new node and resumes unwinding; a throw from the node allocation itself has no pad.", 'target': 'node #115', 'task': 'RE-001', 'twin_comparison': {'differing_offsets': ['0xd2', '0xd3', '0xd4', '0x102', '0x103', '0x104', '0x167', '0x168', '0x169', '0x1b2', '0x1b3', '0x1b4', '0x1be'], 'note': "the twin window 0x5da0640 (vendor node115-vendor-5da0640, the other registered copy of the same build function) differs from 0x5f90bb0 at 13 byte offsets, all inside relative branch displacement fields (the operator new, _M_need_rehash, rehash and __stack_chk_fail calls and the landing pad's jump)", 'sha256_0x5da0640': '02a9a02b3ab1c5d4ea37c26aae1726f92031aadc38aff16bf6995926954be0e6', 'sha256_0x5f90bb0': 'ecb744175923bc17ec29ffae92e98c5c585d4cbc47afa87163f9c67b5134a394', 'window_bytes': 450}, 'unknowns_left_open': ["A type name for the key holder: only its first qword is read (at entry into r12 and again when the new node's value is stored).", "The twin window 0x5da0640's own consumers (call sites 0x5da0e6e, 0x5da17cb) and the tables it serves.", "The rehash body 0x5da04d0's other six direct call sites and their table types.", 'Whether the executed libstdc++ policy matches other libstdc++ builds: _M_need_rehash is resolved at run time, and its algorithm is pinned from the host library on this machine (libstdc++.so.6.0.33), not from bytes inside this artifact.', "The getter at 0x5f91010's own semantics around the second call site (mapped by RE-001-distinct-sum-getter-115; only the site is recorded here)."], 'windows': [{'args': '(rdi = table, rsi = key holder)', 'cie': '0x730230', 'end': '0x5f90d72', 'fde_length': '0x44', 'fde_offset': '0x74a43c', 'lsda': True, 'name': 'insert_helper', 'notes': 'vendor window node115-vendor-5f90bb0 registers this body as a librocksdb-sys 0.11.0+8.1.1 build copy of _Hashtable<u64, u64, Identity, equal_to<u64>, hash<u64>, _Mod_range_hashing, _Default_ranged_hash, _Prime_rehash_policy, _Hashtable_traits<false, true, true>>::_M_insert_unique; landing pad at 0x5f90d66 (LSDA row for 0x5f90cb1..0x5f90d1b) jumps to the shared cleanup block at 0x5f90b86; stack canary checked before both returns', 'semantics': 'insert-if-absent for an identity-hashed u64 set: bucketed or linear-scan find, then allocate/link a 16-byte node, growing through _M_need_rehash and the rehash body 0x5da04d0 when the policy requires it; returns (node, inserted?) in rax/dl', 'size_bytes': 450, 'start': '0x5f90bb0'}, {'args': '(entered by jump: rbx = node to free, rbp = exception object)', 'cie': '0x730230', 'end': '0x5f90bb0', 'fde_length': '0x20', 'fde_offset': '0x74a484', 'lsda': None, 'name': 'shared_cleanup', 'notes': "bare continuation block with its own FDE, sitting between the preceding function's FDE range and the insert helper's; assumes the throwing frame's stack layout (canary slot at rsp + 0x8)", 'semantics': 'sized operator delete (rbx, 0x10), stack-canary check, then _Unwind_Resume (rbp); a canary failure calls __stack_chk_fail', 'size_bytes': 42, 'start': '0x5f90b86'}, {'args': '(rdi = table, rsi = new bucket count, rdx = &saved next_resize)', 'cie': '0x730230', 'end': '0x5da060d', 'fde_length': '0x3c', 'fde_offset': '0x7364a0', 'lsda': True, 'name': 'rehash_body', 'notes': 'vendor window node115-vendor-5da04d0; the new-count-1 case reuses the inline slot at table + 0x30 instead of allocating; the old array is freed unless it was that inline slot; catch block at 0x5da05e0 restores [table + 0x28] from the saved-state pointer and rethrows', 'semantics': "rebuild the bucket array at the new count: allocate and zero the new array, detach the list, re-link each node in original list order after its bucket's current slot owner or as the new head (with the previous-bucket slot fixup), adopt the new array and count; the success path is modelled and the body is executed byte-for-byte in the differential harness", 'size_bytes': 317, 'start': '0x5da04d0'}], 'work_binary': 'work/hl-node-115.bin'}


def records_exact_mismatch(records):
    return None if records == EXPECTED_RECORDS_EXACT else 'records.json'


def fail(message):
    print("FAIL: %s" % message, file=sys.stderr)
    return 1


def main():
    if frames_exact_mismatch((PACKET_DIR / 'frames.txt').read_text().splitlines()):
        return fail('frames.txt exact mismatch')
    if records_exact_mismatch(json.loads((PACKET_DIR / 'records.json').read_text())):
        return fail('records.json exact mismatch')
    data = BINARY.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        return fail("work binary digest mismatch")
    print("digest ok")
    manifest = (PACKET_DIR / "MANIFEST.sha256").read_text().splitlines()
    for line in manifest:
        digest, name = line.split("  ", 1)
        blob = (PACKET_DIR / name).read_bytes()
        if hashlib.sha256(blob).hexdigest() != digest:
            return fail("manifest mismatch for %s" % name)
    print("manifest ok")
    for start, stop, name in WINDOWS:
        proc = subprocess.run(
            ["objdump", "-d", "--start-address=%s" % start,
             "--stop-address=%s" % stop, "work/hl-node-115.bin"],
            cwd=REPO_ROOT, capture_output=True, text=True)
        if proc.returncode != 0:
            return fail("objdump failed for %s" % name)
        if proc.stdout != (PACKET_DIR / name).read_text():
            return fail("excerpt %s differs from a fresh objdump run" % name)
    print("excerpts regenerate byte-for-byte ok")
    for addr, expected in {**SAMPLES, **GATE_SAMPLES}.items():
        raw = data[addr - 0x1000:addr - 0x1000 + len(bytes.fromhex(expected))]
        if raw.hex() != expected:
            return fail("raw bytes mismatch at %#x" % addr)
    print("sampled + gate instruction bytes ok")
    frames = (PACKET_DIR / "frames.txt").read_text()
    for addr, (offset, length) in EXPECTED_FRAMES.items():
        needle = "%s %s" % (offset, length)
        if needle not in frames or ("00000000" + addr[2:]) not in frames:
            return fail("FDE record missing for %s" % addr)
    print("frames ok")
    proc = subprocess.run(
        [sys.executable, str(PACKET_DIR / "census.py")],
        capture_output=True, text=True)
    if proc.returncode != 0:
        return fail("census.py failed: %s" % proc.stderr)
    census = json.loads(proc.stdout)
    expected = {
        "0x5f90bb0": (["0x5f90f9c", "0x5f91217"], []),
        "0x5da0640": (["0x5da0e6e", "0x5da17cb"], []),
        "0x5da04d0": (["0x5da07a6", "0x5dee099", "0x5e2d3dc", "0x5ec7964",
                       "0x5f4dab6", "0x5f90d16", "0x5fa5732"], []),
    }
    for addr, (calls, jumps) in expected.items():
        got = census[addr]
        if got["direct_calls"] != calls or got["tail_jumps"] != jumps:
            return fail("census mismatch for %s" % addr)
        if got["qword_hits"] or got["qword_hits_whole_file"] or got["relative_addend_hits"]:
            return fail("unexpected qword/rela hits for %s" % addr)
    twin = census["twin_comparison"]
    if twin["window_bytes"] != 450 or len(twin["differing_offsets"]) != 13:
        return fail("twin comparison mismatch")
    if twin["sha256_0x5f90bb0"] != "ecb744175923bc17ec29ffae92e98c5c585d4cbc47afa87163f9c67b5134a394":
        return fail("twin comparison digest mismatch for 0x5f90bb0")
    if twin["sha256_0x5da0640"] != "02a9a02b3ab1c5d4ea37c26aae1726f92031aadc38aff16bf6995926954be0e6":
        return fail("twin comparison digest mismatch for 0x5da0640")
    print("census ok")
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "tests" / "test_insert_helper_5f90bb0_115.py")],
        capture_output=True, text=True)
    if proc.returncode != 0 or "tests passed" not in proc.stdout:
        return fail("model tests failed: %s%s" % (proc.stdout, proc.stderr))
    print("model tests ok: %s" % proc.stdout.strip())
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
