"""Verification for the RE-001-flanking-getters-115 packet.

Checks, in order: the work binary digest against provenance, the packet
manifest, verbatim excerpt regeneration, sampled instruction bytes
against a fresh objdump run and the raw binary (including three extra
gate instructions picked at random), the FDE records, the census, and
the model tests. Exits nonzero on the first failure and prints
ALL CHECKS PASSED only when every check passes.

Run from the repository root:
  python3 research/work-items/RE-001-flanking-getters-115/verify.py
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
    ("0x5eeb220", "0x5eeb241", "function_0x5eeb220.txt"),
    ("0x5eeb3a0", "0x5eeb3be", "function_0x5eeb3a0.txt"),
    ("0x5eeb3c0", "0x5eeb3f3", "function_0x5eeb3c0.txt"),
    ("0x5d8c9c0", "0x5d8c9cd", "function_0x5d8c9c0.txt"),
]

# (address, expected raw bytes) sampled from the verbatim excerpts.
# File offset = virtual address - 0x1000 for the .text section.
SAMPLES = {
    0x5EEB220: "f30f1efa",        # endbr64 (getter V entry)
    0x5EEB224: "488b02",          # mov (%rdx),%rax (vptr load)
    0x5EEB22E: "ff9078040000",    # call *0x478(%rax) (virtual slot)
    0x5EEB234: "0fb6c0",          # movzbl %al,%eax (low-byte mask)
    0x5EEB237: "488903",          # mov %rax,(%rbx) (store)
    0x5EEB23A: "b801000000",      # mov $0x1,%eax (return 1)
    0x5EEB240: "c3",              # ret (getter V)
    0x5EEB3A0: "f30f1efa",        # endbr64 (getter S entry)
    0x5EEB3A5: "488bbf88070000",  # mov 0x788(%rdi),%rdi (member load)
    0x5EEB3AF: "e80c16eaff",      # call 0x5d8c9c0 (stub)
    0x5EEB3B4: "488903",          # mov %rax,(%rbx) (store)
    0x5EEB3B7: "b801000000",      # mov $0x1,%eax (return 1)
    0x5EEB3BD: "c3",              # ret (getter S)
    0x5EEB3C0: "f30f1efa",        # endbr64 (getter R entry)
    0x5EEB3C5: "488dba00070000",  # lea 0x700(%rdx),%rdi (refresh arg)
    0x5EEB3D7: "e8b49f1e00",      # call 0x60d5390 (refresh)
    0x5EEB3DC: "48638340140000",  # movslq 0x1440(%rbx),%rax (signed field)
    0x5EEB3E3: "48894500",        # mov %rax,0x0(%rbp) (store)
    0x5EEB3EB: "b801000000",      # mov $0x1,%eax (return 1)
    0x5EEB3F2: "c3",              # ret (getter R)
    0x5D8C9C0: "f30f1efa",        # endbr64 (stub entry)
    0x5D8C9C4: "488b7f28",        # mov 0x28(%rdi),%rdi (sub-object)
    0x5D8C9C8: "e9d3432000",      # jmp 0x5f90da0 (tail jump)
}
# Three extra gate instructions picked at random from the excerpts.
GATE_SAMPLES = {
    0x5EEB228: "4889d7",          # mov %rdx,%rdi (obj to virtual slot)
    0x5EEB3AC: "4889f3",          # mov %rsi,%rbx (out saved)
    0x5EEB3D3: "4883ec08",        # sub $0x8,%rsp (getter R frame)
}
EXPECTED_FRAMES = {
    "0x5eeb220": ("00356dcc", "0000000000000018"),
    "0x5eeb3a0": ("00356eb0", "0000000000000018"),
    "0x5eeb3c0": ("00356ecc", "0000000000000024"),
    "0x5d8c9c0": ("0034bbe4", "0000000000000010"),
}


def fail(message):
    print("FAIL: %s" % message, file=sys.stderr)
    return 1


EXPECTED_RECORDS_EXACT = {'artifact': 'artifacts/node/115/hl-node', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'branch_sites': [{'containing_window': '0x5eeb220', 'kind': 'indirect call', 'site': '0x5eeb22e', 'target': 'virtual slot [vptr + 0x478]'}, {'containing_window': '0x5eeb3a0', 'kind': 'direct call', 'site': '0x5eeb3af', 'target': '0x5d8c9c0'}, {'containing_window': '0x5d8c9c0', 'kind': 'tail jump', 'site': '0x5d8c9c8', 'target': '0x5f90da0'}, {'containing_window': '0x5eeb3c0', 'kind': 'direct call', 'site': '0x5eeb3d7', 'target': '0x60d5390'}], 'by_contract_callees': [{'address': '0x5f90da0', 'pinned': 'argument ([member + 0x28]) and full-width store; internals not modelled', 'role': 'hash-set walk reached only through stub 0x5d8c9c0'}, {'address': '0x60d5390', 'pinned': 'called with obj + 0x700 before the +0x1440 read; return ignored; internals not modelled', 'role': 'shared refresh utility'}, {'address': 'virtual slot 0x478', 'pinned': 'slot offset, argument (obj), low-byte masking; body not modelled', 'role': 'class-dependent predicate'}], 'census': {'0x5d8c9c0': {'direct_calls': ['0x5eeb3af'], 'qword_hits_text': [], 'qword_hits_whole_file': [], 'relative_addends': [], 'tail_jumps': []}, '0x5eeb220': {'direct_calls': [], 'qword_hits_text': [], 'qword_hits_whole_file': [], 'relative_addends': [], 'tail_jumps': []}, '0x5eeb3a0': {'direct_calls': [], 'qword_hits_text': [], 'qword_hits_whole_file': [], 'relative_addends': [], 'tail_jumps': []}, '0x5eeb3c0': {'direct_calls': [], 'qword_hits_text': [], 'qword_hits_whole_file': [], 'relative_addends': [], 'tail_jumps': []}, '0x5f90da0': {'direct_calls': [], 'qword_hits_text': [], 'qword_hits_whole_file': [], 'relative_addends': [], 'tail_jumps': ['0x5d8c9c8']}}, 'question': "What do the unmapped getters flanking the mapped 0x5eeb250..0x5eeb741 run do end to end, including each getter's dispatch?", 'target': 'node #115', 'task': 'RE-001', 'unknowns_left_open': ['Internals of 0x5f90da0 (future item may map it directly).', 'Internals of refresh 0x60d5390 and the body of virtual slot 0x478 (class-dependent).', 'Vtable slots holding these three getters (no direct callers file-wide).'], 'windows': [{'args': '(rdi ignored, rsi = out, rdx = obj)', 'cie': 0, 'end': '0x5eeb241', 'fde_length': '0x18', 'fde_offset': '0x356dcc', 'lsda': None, 'name': 'getter_virtual', 'notes': 'rdi never read; movzbl keeps only the low byte of the slot return', 'semantics': '*out = low_byte(virtual_slot[vptr + 0x478](obj)); return 1 unconditionally; no null check', 'size_bytes': 33, 'start': '0x5eeb220'}, {'args': '(rdi = outer, rsi = out)', 'cie': 0, 'end': '0x5eeb3be', 'fde_length': '0x18', 'fde_offset': '0x356eb0', 'lsda': None, 'name': 'getter_delegating', 'semantics': 'member = [outer + 0x788]; *out = stub_0x5d8c9c0(member) full 64-bit; return 1 unconditionally; no null check', 'size_bytes': 30, 'start': '0x5eeb3a0'}, {'args': '(rdi = member)', 'cie': 0, 'end': '0x5d8c9cd', 'fde_length': '0x10', 'fde_offset': '0x34bbe4', 'lsda': None, 'name': 'stub', 'semantics': 'tail-jump to 0x5f90da0 with [member + 0x28]; no ret of its own', 'size_bytes': 13, 'start': '0x5d8c9c0'}, {'args': '(rdi ignored, rsi = out, rdx = obj)', 'cie': 0, 'end': '0x5eeb3f3', 'fde_length': '0x24', 'fde_offset': '0x356ecc', 'lsda': None, 'name': 'getter_refresh', 'notes': 'rdi never read', 'semantics': 'call 0x60d5390(obj + 0x700), return ignored; *out = sign_extend32([obj + 0x1440]); return 1 unconditionally; no null check', 'size_bytes': 51, 'start': '0x5eeb3c0'}], 'work_binary': 'work/hl-node-115.bin'}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ["RELA scan for node #115's flanking getters 0x5eeb220/0x5eeb3a0/0x5eeb3c0,", 'stub 0x5d8c9c0 and target 0x5f90da0 (see census.py for the scanner).', '', 'Scanned ranges: .rela.dyn at file offset 0x6be8, length 0x163cc8, and', '.rela.plt at file offset 0x16a8b0, length 0x1a10, 24 bytes per entry,', 'RELATIVE addend in the third qword of each entry.', '', 'Result: no RELATIVE addend equals 0x5eeb220, 0x5eeb3a0, 0x5eeb3c0,', '0x5d8c9c0 or 0x5f90da0. No vtable/data slot for these windows is', 'claimed; the getters have no direct callers file-wide and are reached', 'through vtables, like the neighbouring mapped getters.']

def relocations_exact_mismatch(value):
    return None if list(value) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if records_exact_mismatch(__import__('json').loads((_packet / 'records.json').read_text())):
        raise SystemExit('records.json exact mismatch')
    if relocations_exact_mismatch((_packet / 'relocations.txt').read_text().splitlines()):
        raise SystemExit('relocations.txt exact mismatch')

def main():
    _exact_packet_check()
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
        "0x5eeb220": ([], []),
        "0x5eeb3a0": ([], []),
        "0x5eeb3c0": ([], []),
        "0x5d8c9c0": (["0x5eeb3af"], []),
        "0x5f90da0": ([], ["0x5d8c9c8"]),
    }
    for addr, (calls, jumps) in expected.items():
        got = census[addr]
        if got["direct_calls"] != calls or got["tail_jumps"] != jumps:
            return fail("census mismatch for %s" % addr)
        if got["qword_hits"] or got["qword_hits_whole_file"] or got["relative_addend_hits"]:
            return fail("unexpected qword/rela hits for %s" % addr)
    print("census ok")
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "tests" / "test_flanking_getters_115.py")],
        capture_output=True, text=True)
    if proc.returncode != 0 or "tests passed" not in proc.stdout:
        return fail("model tests failed: %s%s" % (proc.stdout, proc.stderr))
    print("model tests ok: %s" % proc.stdout.strip())
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
