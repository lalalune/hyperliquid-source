"""Standalone verifier for RE-001-hash-merge-accs-61c27f0-115.

Usage (from a worktree whose work/hl-node-115.bin is the
materialized node binary, or from the cleanroom verifier):

    python3 research/work-items/RE-001-hash-merge-accs-61c27f0-115/verify.py

What is checked (each failure prints FAIL <label>):
  * The sha256 of artifacts/node/115/hl-node and
    work/hl-node-115.bin both equal the pinned node #115
    digest (the git-lfs pointer is expanded before hashing,
    so this passes on a fresh clone without manual smudge).
  * main.txt matches a fresh objdump of the routine window
    (0x61c27f0..0x61c2888) byte-for-byte.
  * Spot bytes at key instructions of the body (entry push,
    the four pair multiplications, the start-value addition,
    the avalanche movabs and the closing ret) decoded from the
    ELF bytes.
  * frames.txt FDE ranges all appear in a fresh
    readelf --debug-dump=frames (the routine, both caller
    bodies and the parent dispatch).
  * No RELATIVE relocation mentions the routine address, and
    relocations.txt records the same facts.
  * census.py reproduces exactly the pinned census: two
    direct calls (0x61c2c8e, 0x61c31fc), no tail jumps, and no
    internal calls or jumps of any kind.
  * callers.tsv lists exactly the pinned callers.
  * records.json matches the address, FDE ranges, census
    counts and the pinned consumers.
  * The packet model tests pass.
  * MANIFEST.sha256 covers the other packet files exactly.
"""

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOWS = [
    ("main.txt", 0x61C27F0, 0x61C2888),
]

EXPECTED_CALLS = {0x61C27F0: ["0x61c2c8e", "0x61c31fc"]}
EXPECTED_JUMPS = {0x61C27F0: []}
EXPECTED_INTERNAL_CALLS = []
EXPECTED_INTERNAL_JUMPS = []
EXPECTED_INTERNAL_INDIRECT_CALLS = []
EXPECTED_INTERNAL_INDIRECT_JUMPS = []

SPOT_BYTES = {
    0x61C27F0: "4154",                 # push %r12 (entry)
    0x61C27F2: "4c8b07",               # mov (%rdi),%r8 (acc word 0)
    0x61C27F5: "4989d2",               # mov %rdx,%r10 (start saved)
    0x61C27FB: "4c3306",               # xor (%rsi),%r8 (secret word 0)
    0x61C2806: "415c",                 # pop %r12
    0x61C2808: "49f7e0",               # mul %r8 (pair 0 product)
    0x61C2824: "48f7e2",               # mul %rdx (pair 1 product)
    0x61C2835: "4801d6",               # add %rdx,%rsi (fold 2 into sum)
    0x61C2843: "4c01d6",               # add %r10,%rsi (start into sum)
    0x61C2868: "48c1e825",             # shr $0x25,%rax (avalanche)
    0x61C286F: "48baf979379eb1675616",  # movabs PRIME64_2,%rdx
    0x61C2879: "480fafc2",             # imul %rdx,%rax
    0x61C2887: "c3",                   # ret
}


def check(ok, label):
    if not ok:
        print("FAIL %s" % label)
        sys.exit(1)


def hash_file(path):
    checkout = subprocess.run(
        ["git", "lfs", "smudge"], input=path.read_bytes(),
        capture_output=True, cwd=ROOT)
    expanded = checkout.stdout if checkout.returncode == 0 else b""
    data = expanded if len(expanded) > 1024 else path.read_bytes()
    return hashlib.sha256(data).hexdigest()


def objdump_range(start, stop):
    return subprocess.run(
        ["objdump", "-d", "--start-address=%#x" % start,
         "--stop-address=%#x" % stop, "work/hl-node-115.bin"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout


def check_digest():
    artifact = Path(subprocess.run(
        ["git", "rev-parse", "--show-toplevel"], capture_output=True,
        text=True, check=True).stdout.strip())
    for label, path in (("digest", artifact / "artifacts/node/115/hl-node"),
                        ("work binary", ROOT / "work/hl-node-115.bin")):
        check(path.exists() and hash_file(path) == DIGEST, label)


def check_excerpts():
    for name, start, stop in WINDOWS:
        stored = (PACKET / name).read_text()
        check(objdump_range(start, stop) == stored, "excerpt %s" % name)


def check_spot_bytes():
    blob = (ROOT / "work/hl-node-115.bin").read_bytes()
    for address, want in SPOT_BYTES.items():
        raw = bytes.fromhex(want)
        got = blob[address - 0x1000:address - 0x1000 + len(raw)]
        check(got == raw, "spot bytes %#x" % address)


def check_frames():
    stored = (PACKET / "frames.txt").read_text()
    fresh = subprocess.run(
        ["readelf", "--debug-dump=frames", "work/hl-node-115.bin"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    for line in stored.splitlines():
        match = re.search(r"pc=([0-9a-f]+)\.\.([0-9a-f]+)", line)
        check(match is not None, "frames line shape: %s" % line)
        needle = "pc=%s..%s" % (match.group(1), match.group(2))
        check(needle in fresh, "frame %s" % needle)
    for start, stop in ((0x61C27F0, 0x61C2888),
                        (0x61C2890, 0x61C2CAD),
                        (0x61C2CB0, 0x61C3221),
                        (0x61C3530, 0x61C389D)):
        check("pc=%016x..%016x" % (start, stop) in fresh,
              "fde %#x" % start)


def check_relocations():
    text = subprocess.run(
        ["readelf", "-r", "work/hl-node-115.bin"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    for target in EXPECTED_CALLS:
        for line in text.splitlines():
            check(not (("%x" % target) in line and "RELATIVE" in line),
                  "no RELATIVE record for %#x" % target)
    stored = (PACKET / "relocations.txt").read_text()
    check("no R_X86_64_RELATIVE record carries it as" in stored,
          "relocations records the no-relative fact")
    check("no whole-file stored qword equals it" in stored,
          "relocations records the no-stored-qword fact")


def frame_ranges():
    fresh = subprocess.run(
        ["readelf", "--debug-dump=frames", "work/hl-node-115.bin"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    ranges = []
    for line in fresh.splitlines():
        match = re.search(r"pc=([0-9a-f]+)\.\.([0-9a-f]+)", line)
        if match:
            ranges.append((int(match.group(1), 16),
                           int(match.group(2), 16)))
    return ranges


def check_census():
    venv = (Path.home() / "workspace/hl-1105-h30/scratch/venv/bin/python")
    python = str(venv) if venv.exists() else sys.executable
    out = subprocess.run([python, str(PACKET / "census.py")],
                         capture_output=True, text=True, check=True,
                         cwd=ROOT).stdout
    ranges = frame_ranges()

    def smallest_fde(site):
        enclosing = [(a, b) for (a, b) in ranges if a <= site < b]
        check(bool(enclosing), "caller fde for %#x" % site)
        return min(enclosing, key=lambda ab: ab[1] - ab[0])

    tsv_calls = {}
    for line in (PACKET / "callers.tsv").read_text().splitlines():
        if not line.strip():
            continue
        site, target, fde, kind = line.split("\t")
        site_value = int(site, 16)
        a, b = smallest_fde(site_value)
        check(fde == "%#x..%#x" % (a, b),
              "caller fde shape %s" % site)
        check(kind == "call", "caller kind %s" % site)
        tsv_calls.setdefault(target, []).append(site)

    for target, want in EXPECTED_CALLS.items():
        match = re.search(r"routine %#x: direct calls: (\[.*\])" % target,
                          out)
        check(match is not None and match.group(1) == str(want),
              "census calls %#x" % target)
        check(sorted(tsv_calls.get("%#x" % target, [])) == sorted(want),
              "callers.tsv calls %#x" % target)
    for target, want in EXPECTED_JUMPS.items():
        match = re.search(r"routine %#x: tail jumps: (\[.*\])" % target,
                          out)
        check(match is not None and match.group(1) == str(want),
              "census tail jumps %#x" % target)
    for label, expected in (("internal calls", EXPECTED_INTERNAL_CALLS),
                            ("internal tail jumps", EXPECTED_INTERNAL_JUMPS),
                            ("internal indirect calls",
                             EXPECTED_INTERNAL_INDIRECT_CALLS),
                            ("internal indirect tail jumps",
                             EXPECTED_INTERNAL_INDIRECT_JUMPS)):
        for target in EXPECTED_CALLS:
            match = re.search(r"routine %#x: %s: (\[.*\])"
                              % (target, label), out)
            check(match is not None and match.group(1) == str(expected),
                  "census %s" % label)


def check_records():
    records = json.loads((PACKET / "records.json").read_text())
    routine = records["routine"]
    check(records["task"] == "RE-001", "records task")
    check(records["artifact_sha256"] == DIGEST, "records digest")
    check(routine["address"] == "0x61c27f0", "records address")
    check(routine["fde"] == "0x61c27f0..0x61c2888", "records fde")
    check(routine["size_bytes"] == 152, "records size")
    check(routine["internal_calls"] == len(EXPECTED_INTERNAL_CALLS),
          "records internal calls")
    check(routine["internal_tail_jumps"] == len(EXPECTED_INTERNAL_JUMPS),
          "records internal tail jumps")
    check(routine["internal_indirect_calls"]
          == len(EXPECTED_INTERNAL_INDIRECT_CALLS),
          "records internal indirect calls")
    check(routine["internal_indirect_tail_jumps"]
          == len(EXPECTED_INTERNAL_INDIRECT_JUMPS),
          "records internal indirect tail jumps")
    census = records["census"]
    check(census["direct_call_count"]
          == sum(len(v) for v in EXPECTED_CALLS.values()),
          "records census calls")
    check(census["tail_jump_count"]
          == sum(len(v) for v in EXPECTED_JUMPS.values()),
          "records census tail jumps")
    check(census["relative_addends"] == 0, "records census relative")
    check(census["stored_qwords"] == 0, "records census stored qwords")
    consumers = records["consumers"]
    check(len(consumers) == 2, "records consumers count")
    check(sorted(c["site"] for c in consumers)
          == ["0x61c2c8e", "0x61c31fc"], "records consumer sites")
    check(sorted(c["caller_fde"] for c in consumers)
          == ["0x61c2890..0x61c2cad", "0x61c2cb0..0x61c3221"],
          "records consumer fdes")
    check(records["fold"]["pairs"] == 4, "records fold pairs")
    check("0x165667b19e3779f9" in records["avalanche"]["rule"],
          "records avalanche constant")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, str(ROOT / "tests/test_hash_merge_accs_61c27f0_115.py")],
        capture_output=True, text=True, cwd=ROOT)
    check(out.returncode == 0 and "checks pass" in out.stdout,
          "model tests")


def check_manifest():
    lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
    seen = set()
    for line in lines:
        digest, name = line.split("  ", 1)
        path = PACKET / name
        check(path.exists(), "manifest file %s" % name)
        check(hashlib.sha256(path.read_bytes()).hexdigest() == digest,
              "manifest hash %s" % name)
        seen.add(name)
    check(seen == {"README.md", "records.json", "main.txt",
                   "frames.txt", "relocations.txt", "callers.tsv",
                   "export_excerpts.py", "census.py", "verify.py",
                   "differential.py"},
          "manifest set")


EXPECTED_FRAMES_EXACT = ['00376d44 0000000000000018 00376d48 FDE cie=00000000 pc=00000000061c27f0..00000000061c2888', '00376d60 0000000000000018 00376d64 FDE cie=00000000 pc=00000000061c2890..00000000061c2cad', '00376d7c 0000000000000020 00376d80 FDE cie=00000000 pc=00000000061c2cb0..00000000061c3221', '00376de0 0000000000000038 00376de4 FDE cie=00000000 pc=00000000061c3530..00000000061c389d']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'artifact': 'artifacts/node/115/hl-node', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'avalanche': {'input': 'the sum of the start value and the four fold terms', 'rule': 'x ^= x >> 37; x = x * 0x165667b19e3779f9 (mod 2^64); x ^= x >> 32'}, 'census': {'direct_call_count': 2, 'internal_calls': 0, 'internal_indirect_calls': 0, 'internal_indirect_tail_jumps': 0, 'internal_tail_jumps': 0, 'relative_addends': 0, 'stored_qwords': 0, 'tail_jump_count': 0}, 'closes_unknown': "The with-seed hash-long packet (RE-001-hash-long-seed-61c2cb0-115, PR #3510) left this merge callee by contract only -- its arguments and that its rax is returned, without the fold, the sum or the closing avalanche; the family parent packet (RE-001-hash-callee-61c3530-115, PR #3486) likewise cites the merge only through its callers. The fold rule, the pair order, the start handling and the avalanche constants are pinned here from this body's own instructions.", 'consumers': [{'arguments': "rdi = the caller's accumulator array (its frame base, rsp); rsi = 0x97df0b (the default secret + 11 bytes); rdx = length * PRIME64_1 (movabs PRIME64_1 at 0x61c2c76, imul by the length in rdi at 0x61c2c87, before rdi is overwritten at 0x61c2c8b)", 'caller_fde': '0x61c2890..0x61c2cad', 'kind': 'call', 'note': "The seedless hash-long body 0x61c2890 calls the merge once, at the end of its accumulation, and returns its rax. This packet pins the call site and its argument setup only; the seedless body's own instructions are not claimed here.", 'site': '0x61c2c8e'}, {'arguments': 'rdi = the accumulator array (frame +0x00); rsi = the custom secret + 11 bytes (frame +0x4b); rdx = length * PRIME64_1 (movabs PRIME64_1 at 0x61c31e6, imul by the length in r8 at 0x61c31f8)', 'caller_fde': '0x61c2cb0..0x61c3221', 'kind': 'call', 'note': 'The with-seed hash-long body 0x61c2cb0 calls the merge once, at the end of its accumulation, and returns its rax; pinned as a body by RE-001-hash-long-seed-61c2cb0-115 (PR #3510).', 'site': '0x61c31fc'}], 'fold': {'pairs': 4, 'rule': 'for pair i = 0..3, fold(acc[2i] XOR secret64[16i], acc[2i+1] XOR secret64[16i+8]), where fold(a, b) = lo64(a * b) XOR hi64(a * b) from one 128-bit mul; the result sum is start + fold0 + fold1 + fold2 + fold3 (mod 2^64; in instruction order the start value is added third, after the second fold term, which does not change the total)'}, 'never_written': ['the accumulator window: the body reads all 64 bytes at rdi and stores none', 'the secret window: the body reads exactly the 64 bytes at rsi and stores none', 'any other memory, apart from the transient 8-byte stack slot of the push %r12 at entry, restored by the matching pop %r12 at 0x61c2806'], 'node': 115, 'reads': [{'object': 'accumulator window', 'offset': 'bytes 0..64 at rdi', 'role': 'the eight accumulator qwords; each is XORed with the matching secret qword and multiplied pairwise', 'width': 8}, {'object': 'secret window', 'offset': 'bytes 0..64 at rsi', 'role': 'eight secret qwords in order; both callers hand a pointer 11 bytes into a 192-byte secret, but the body reads only at the pointer given', 'width': 8}], 'routine': {'address': '0x61c27f0', 'arguments': ['rdi: pointer to the eight accumulator qwords (64 bytes, read only)', 'rsi: pointer to the 64-byte secret window (read only)', 'rdx: start value (both callers pass length * PRIME64_1)'], 'direct_calls': 2, 'fde': '0x61c27f0..0x61c2888', 'internal_calls': 0, 'internal_indirect_calls': 0, 'internal_indirect_tail_jumps': 0, 'internal_tail_jumps': 0, 'return': 'rax = avalanche(start + fold0 + fold1 + fold2 + fold3)', 'size_bytes': 152, 'tail_jumps': 0}, 'task': 'RE-001', 'unknowns': ['The seedless hash-long body 0x61c2890 (FDE 0x61c2890..0x61c2cad, 1053 bytes) remains pinned only as a consumer: its merge call site and argument setup are recorded here, and its dispatch from the parent 0x61c3530 is pinned by RE-001-hash-callee-61c3530-115, but its own instructions -- the default-secret accumulation loops and the exact lane schedule -- are not claimed by any packet yet.', 'The exact source spelling is not claimed beyond the RE-002 vendor census identity for this body (librocksdb-sys 0.11.0+8.1.1 `XXPH3_mergeAccs`, 152 bytes at file offset 102508528); the body itself carries no symbol.', 'Behaviour on invalid pointers (a null or short accumulator or secret window) is not claimed: the body dereferences both pointers unconditionally, and no caller hands it anything but full windows.'], 'writes': [{'object': 'caller stack', 'offset': 'the 8 bytes at rsp-8 on entry', 'role': 'the push %r12 slot; r12 is never written by the body and the matching pop %r12 at 0x61c2806 restores rsp, so the pair has no observable effect', 'width': 8}]}

def records_exact_mismatch(records):
    return None if records == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ['Relocations for the hash merge-accumulators window (from .rela.dyn and .rela.plt):', '', 'the routine 0x61c27f0 itself: no R_X86_64_RELATIVE record carries it as', '  addend; no whole-file stored qword equals it', '', 'The window is reached only through the two direct calls at', '0x61c2c8e and 0x61c31fc (see census.py output, reproduced by', 'verify.py). The body itself resolves no GOT slot: it makes no', 'call of any kind, reads no GOT entry, and its only transfers', 'are the balanced push/pop of %r12 and the final ret. Neither', "caller passes this routine's address in memory: both load the", 'argument registers directly. The seedless caller loads the', 'secret pointer 0x97df0b with a RIP-relative lea at 0x61c2c80 --', "that records the default secret's address, not this routine's."]

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

def main():
    check(frames_exact_mismatch((PACKET / 'frames.txt').read_text().splitlines()) is None, 'frames.txt exact mismatch')
    check(records_exact_mismatch(json.loads((PACKET / 'records.json').read_text())) is None, 'records.json exact mismatch')
    check(relocations_exact_mismatch((PACKET / 'relocations.txt').read_text().splitlines()) is None, 'relocations.txt exact mismatch')
    check_digest()
    check_excerpts()
    check_spot_bytes()
    check_frames()
    check_relocations()
    check_census()
    check_records()
    check_model_tests()
    check_manifest()
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
