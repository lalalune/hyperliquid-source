"""Verification for the RE-001-mem-mapping-destructor-d4f70-115 packet.

Checks, in order: the work binary digest against provenance, the packet
manifest, verbatim excerpt regeneration, sampled instruction bytes
against a fresh objdump run and the raw binary (including the padding
gate bytes), the FDE records, the census, the call-site raw bytes, and
the model tests. Exits nonzero on the first failure and prints ALL
CHECKS PASSED only when every check passes.

Run from the repository root:
  python3 research/work-items/RE-001-mem-mapping-destructor-d4f70-115/verify.py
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

# (address, expected raw bytes) sampled from the verbatim excerpt.
SAMPLES = {
    0x60D4F70: "f30f1efa",        # endbr64 (entry)
    0x60D4F74: "488b07",          # mov (%rdi),%rax (pointer word)
    0x60D4F77: "4885c0",          # test %rax,%rax
    0x60D4F7A: "7414",            # je (null path to the ret)
    0x60D4F7C: "488b7708",        # mov 0x8(%rdi),%rsi (length word)
    0x60D4F80: "4889c7",          # mov %rax,%rdi
    0x60D4F83: "e978bc3100",      # jmp munmap@plt 0x63f0c00 (tail)
    0x60D4F90: "c3",              # ret (null path)
}
GATE_SAMPLES = {
    0x60D4F88: "0f1f840000000000",  # nopl padding inside the FDE
}
# Call sites: (address, call bytes, bytes of the immediately following
# instruction).
CALL_SITES = {
    0x605CCC7: ("e8a4820700", "4939df"),
    0x605CD07: ("e864820700", "48396c2410"),
    0x605CD27: ("e844820700", "4c392c24"),
    0x605CEE7: ("e884800700", "48392c24"),
    0x605CFD9: ("e8927f0700", "488b442428"),
    0x605D08E: ("e8dd7e0700", "488b442428"),
    0x605DBA7: ("e8c4730700", "4c39f3"),
    0x605DBD7: ("e894730700", "48396c2408"),
    0x605DBF7: ("e874730700", "4c392c24"),
    0x605DC87: ("e8e4720700", "48392c24"),
    0x60D4FB5: ("e8b6ffffff", "f30f6f4500"),
}
WINDOWS = [
    ("0x60d4f70", "0x60d4f91", "main.txt"),
]
EXPECTED_CENSUS = {
    "0x60d4f70": {"direct_calls": ["0x605ccc7", "0x605cd07",
                                   "0x605cd27", "0x605cee7",
                                   "0x605cfd9", "0x605d08e",
                                   "0x605dba7", "0x605dbd7",
                                   "0x605dbf7", "0x605dc87",
                                   "0x60d4fb5"],
                  "tail_jumps": [],
                  "qword_hits": [], "relative_addend_hits": [],
                  "qword_hits_whole_file": []},
}
EXPECTED_FRAMES = [
    "pc=00000000060d4f70..00000000060d4f91",
]


EXPECTED_FRAMES_EXACT = ['0036c9ec 0000000000000010 0036c9f0 FDE cie=00000000 pc=00000000060d4f70..00000000060d4f91', 'Caller containing-function FDEs, confirmed from the same readelf frames dump: 0x605cc30..0x605cf73 (member destroy, four call sites, mapped by merged RE-001-destructor-pair-115), 0x605cfd6..0x605cffb (unwind cleanup block, one call site), 0x605d000..0x605d3a1 (arena grow window, one call site), 0x605db40..0x605dcb2 (destructor-like body, four call sites), 0x60d4fa0..0x60d4fdc (move-assignment neighbour, one call site).', '0075a040 0000000000000068 00029e14 FDE cie=00730230 pc=000000000605cc30..000000000605cf73', '0075a0fc 0000000000000020 00029ed0 FDE cie=00730230 pc=000000000605cfd6..000000000605cffb', '0075a0ac 000000000000004c 00029e80 FDE cie=00730230 pc=000000000605d000..000000000605d3a1', '0036776c 0000000000000060 00367770 FDE cie=00000000 pc=000000000605db40..000000000605dcb2', '0036ca00 0000000000000024 0036ca04 FDE cie=00000000 pc=00000000060d4fa0..00000000060d4fdc']


def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'artifact': 'artifacts/node/115/hl-node', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'body_records': [{'arm': 'pointer word [pair + 0x00] is null', 'effect': 'return at once; the length word is never read, no call is made, no memory is written', 'return': 'rax = 0 (the loaded pointer word)', 'site': '0x60d4f7a (je to the ret at 0x60d4f90)'}, {'arm': 'pointer word [pair + 0x00] is non-null', 'effect': 'length word [pair + 0x08] is loaded into rsi, the pointer word is moved into rdi, and the body tail-jumps to munmap through the PLT stub; the pair itself is not modified', 'return': "rax = munmap's return value, passed through unchanged", 'site': '0x60d4f83'}], 'call_site_records': [{'arg': 'rdi = walking pointer over an array of pairs (element loaded from the outer entry, 0x10-byte stride)', 'containing_fde': '0x605cc30..0x605cf73', 'kind': 'call', 'note': 'first of four sites in the member destroy mapped by merged RE-001-destructor-pair-115 (PR #2133), which cited this routine by contract only as its element destroy', 'site': '0x605ccc7'}, {'arg': 'rdi = walking pointer over a second array of pairs (rbp, 0x10-byte stride)', 'containing_fde': '0x605cc30..0x605cf73', 'kind': 'call', 'note': 'same containing body as 0x605ccc7', 'site': '0x605cd07'}, {'arg': 'rdi = walking pointer over a third array of pairs (r13, 0x10-byte stride)', 'containing_fde': '0x605cc30..0x605cf73', 'kind': 'call', 'note': 'same containing body as 0x605ccc7', 'site': '0x605cd27'}, {'arg': 'rdi = walking pointer over a fourth array of pairs (rbp, 0x10-byte stride)', 'containing_fde': '0x605cc30..0x605cf73', 'kind': 'call', 'note': "same containing body as 0x605ccc7; the loop runs after the body's sized-delete tail path for its +0x818 array", 'site': '0x605cee7'}, {'arg': 'rdi = r12, a pair pointer held across the protected region', 'containing_fde': '0x605cfd6..0x605cffb', 'kind': 'call', 'note': 'the containing FDE is an unwind cleanup block: after this call it runs the stack-canary check and calls _Unwind_Resume, so this call executes on an unwind path; the owning body is not pinned', 'site': '0x605cfd9'}, {'arg': 'rdi = r12, the pair pointer held by the arena grow routine', 'containing_fde': '0x605d000..0x605d3a1', 'kind': 'call', 'note': 'called unconditionally right after an optional call to 0x605e830 under a null test of a different pointer; the containing window is cited at this site only', 'site': '0x605d08e'}, {'arg': 'rdi = walking pointer over an array of pairs (r14, 0x10-byte stride)', 'containing_fde': '0x605db40..0x605dcb2', 'kind': 'call', 'note': "first of four sites in a destructor-like body whose pair-array loops mirror the member destroy's; the containing body is not pinned by this packet", 'site': '0x605dba7'}, {'arg': 'rdi = walking pointer over a second array of pairs (rbp, 0x10-byte stride)', 'containing_fde': '0x605db40..0x605dcb2', 'kind': 'call', 'note': 'same containing body as 0x605dba7', 'site': '0x605dbd7'}, {'arg': 'rdi = walking pointer over a third array of pairs (r13, 0x10-byte stride)', 'containing_fde': '0x605db40..0x605dcb2', 'kind': 'call', 'note': 'same containing body as 0x605dba7', 'site': '0x605dbf7'}, {'arg': 'rdi = walking pointer over a fourth array of pairs (rbp, 0x10-byte stride)', 'containing_fde': '0x605db40..0x605dcb2', 'kind': 'call', 'note': 'same containing body as 0x605dba7', 'site': '0x605dc87'}, {'arg': 'rdi = the destination pair of the move-assignment neighbour body, with rsi = the source pair held in rbp', 'containing_fde': '0x60d4fa0..0x60d4fdc', 'kind': 'call', 'note': "called only when destination != source; the call releases the destination's previously held mapping, after which the neighbour body copies the source pair over the destination and zeroes the source pair; the neighbour body is cited at this call site only, not pinned as a window", 'site': '0x60d4fb5'}], 'census': {'0x60d4f70': {'direct_calls': ['0x605ccc7', '0x605cd07', '0x605cd27', '0x605cee7', '0x605cfd9', '0x605d08e', '0x605dba7', '0x605dbd7', '0x605dbf7', '0x605dc87', '0x60d4fb5'], 'qword_hits': [], 'qword_hits_whole_file': [], 'relative_addend_hits': [], 'tail_jumps': []}}, 'node': 115, 'plt_record': {'got_slot': '0x64ee250', 'kind': 'tail jump (e9 rel32)', 'relocation': 'R_X86_64_JUMP_SLOT', 'site': '0x60d4f83', 'stub': '0x63f0c00', 'symbol': 'munmap@GLIBC_2.2.5'}, 'task_id': 'RE-001', 'unknowns': ["Which class owns each pair array at the call sites, beyond the member destroy's 0x8f0-byte member object mapped by RE-001-destructor-pair-115 and this window's RE-002 identity", 'The owning body of the unwind cleanup block 0x605cfd6..0x605cffb and of the destructor-like body 0x605db40..0x605dcb2', "Whether any caller observes munmap's return value: every census call site ignores rax after the call (the routine is void at source level)"], 'vendor_identity': {'identity': 'rocksdb::MemMapping destructor (librocksdb-sys 0.11.0+8.1.1)', 'rebuild_match': '30/33 bytes', 'source': 'RE-002 vendor census (research/work-items/RE-002-node115-vendor-census)', 'status': "cited as provenance only; this packet's claims rest on the binary itself"}, 'windows': [{'cie': '0x0', 'end': '0x60d4f91', 'excerpt': 'main.txt', 'fde_length': '0x10', 'fde_offset': '0x36c9ec', 'lsda': None, 'name': 'mem_mapping_release', 'size_bytes': 33, 'start': '0x60d4f70'}], 'work_binary': 'work/hl-node-115.bin'}


def records_exact_mismatch(records):
    return None if records == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_CALLERS_EXACT = ['site\ttarget\tcaller_fde\tkind', '0x605ccc7\t0x60d4f70\t0x605cc30..0x605cf73\tcall', '0x605cd07\t0x60d4f70\t0x605cc30..0x605cf73\tcall', '0x605cd27\t0x60d4f70\t0x605cc30..0x605cf73\tcall', '0x605cee7\t0x60d4f70\t0x605cc30..0x605cf73\tcall', '0x605cfd9\t0x60d4f70\t0x605cfd6..0x605cffb\tcall', '0x605d08e\t0x60d4f70\t0x605d000..0x605d3a1\tcall', '0x605dba7\t0x60d4f70\t0x605db40..0x605dcb2\tcall', '0x605dbd7\t0x60d4f70\t0x605db40..0x605dcb2\tcall', '0x605dbf7\t0x60d4f70\t0x605db40..0x605dcb2\tcall', '0x605dc87\t0x60d4f70\t0x605db40..0x605dcb2\tcall', '0x60d4fb5\t0x60d4f70\t0x60d4fa0..0x60d4fdc\tcall']


def callers_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CALLERS_EXACT else 'callers.tsv'


def fail(msg):
    print("FAIL: %s" % msg, file=sys.stderr)
    return 1


def main():
    if frames_exact_mismatch((PACKET_DIR / 'frames.txt').read_text().splitlines()):
        fail('frames.txt exact mismatch')
    if records_exact_mismatch(json.loads((PACKET_DIR / 'records.json').read_text())):
        fail('records.json exact mismatch')
    if callers_exact_mismatch((PACKET_DIR / 'callers.tsv').read_text().splitlines()):
        fail('callers.tsv exact mismatch')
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
         str(REPO_ROOT / "tests" / "test_mem_mapping_destructor_d4f70_115.py")],
        cwd=REPO_ROOT, capture_output=True, text=True)
    if model.returncode != 0 or "ALL TESTS PASSED" not in model.stdout:
        return fail("model tests failed: %s%s"
                    % (model.stdout, model.stderr))
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
