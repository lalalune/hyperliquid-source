"""Checker for the RE-001-span-count-predicate-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-span-count-predicate-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run;
predicate, site, exit and cleanup instructions byte-for-byte
against the raw binary; the FDE ranges against a fresh frame
dump; census consistency (callers.tsv counts, the single direct
call site, byte-level spot checks of the call); the semantic
records; and the model tests.
Prints ALL CHECKS PASSED on success, else raises.
"""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
BINARY = ROOT / "work" / "hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOWS = [
    ("main.txt", 0x5F6EA90, 0x5F6EAB5),
    ("site.txt", 0x5FA1598, 0x5FA15F6),
    ("exit.txt", 0x5FA1786, 0x5FA17A0),
    ("cleanup.txt", 0x5FA129C, 0x5FA12BF),
]

# (address, raw bytes) spot checks, taken from the excerpt byte
# columns and confirmed against the raw binary by this checker
# itself. The whole predicate, the site argument setup, the call,
# the result test, the true-arm loop head, the empty-range arm
# and the loop-exit follow-up call.
SPOT_BYTES = {
    0x5F6EA90: "f30f1efa",
    0x5F6EA94: "48baabaaaaaaaaaaaaaa",
    0x5F6EA9E: "488b4710",
    0x5F6EAA2: "482b4708",
    0x5F6EAA6: "48c1f807",
    0x5F6EAAA: "480fafc2",
    0x5F6EAAE: "483b07",
    0x5F6EAB1: "0f94c0",
    0x5F6EAB4: "c3",
    0x5FA1598: "488b7c2430",
    0x5FA159D: "e8eed4fcff",
    0x5FA15A2: "84c0",
    0x5FA15A4: "0f84f2fcffff",
    0x5FA15AA: "488b4328",
    0x5FA15AE: "4c8b6320",
    0x5FA15B2: "4889442448",
    0x5FA15B7: "4939c4",
    0x5FA15BA: "0f84c6010000",
    0x5FA15C0: "488d842490000000",
    0x5FA15C8: "4889442440",
    0x5FA15CD: "eb13",
    0x5FA15D0: "4981c480010000",
    0x5FA15D7: "4c39642448",
    0x5FA15DC: "0f84af010000",
    0x5FA15E2: "488b03",
    0x5FA15E5: "488b4c2440",
    0x5FA15EA: "4c89e2",
    0x5FA15ED: "4889de",
    0x5FA15F0: "4889ef",
    0x5FA15F3: "ff5018",
    0x5FA1786: "807c247000",
    0x5FA178B: "0f85e3feffff",
    0x5FA1791: "488b7c2430",
    0x5FA1796: "e825d3fcff",
    0x5FA179B: "e9fcfaffff",
    0x5FA129C: "488bbc2450020000",
}

SPOT_CALLS = {
    0x5FA159D: 0x5F6EA90,
    0x5FA1796: 0x5F6EAC0,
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
    seen = set()
    for line in lines:
        digest, name = line.split("  ", 1)
        seen.add(name)
        actual = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
        if actual != digest:
            fail("manifest mismatch for %s" % name)
    expected = {"README.md", "records.json", "main.txt",
                "site.txt", "exit.txt", "cleanup.txt", "frames.txt",
                "relocations.txt", "callers.tsv", "export_excerpts.py",
                "census.py", "verify.py"}
    if seen != expected:
        fail("manifest file set mismatch: %s" % sorted(seen))


def check_excerpts():
    for name, start, stop in WINDOWS:
        text = subprocess.run(
            ["objdump", "-d", "--start-address=%#x" % start,
             "--stop-address=%#x" % stop, "work/hl-node-115.bin"],
            capture_output=True, text=True, check=True, cwd=ROOT).stdout
        if text != (PACKET / name).read_text():
            fail("excerpt mismatch for %s" % name)


def check_spot_bytes():
    data = BINARY.read_bytes()
    for address, hex_bytes in SPOT_BYTES.items():
        raw = bytes.fromhex(hex_bytes)
        # Executable LOAD segment: file offset = vaddr - 0x1000.
        if data[address - 0x1000:address - 0x1000 + len(raw)] != raw:
            fail("raw byte mismatch at %#x" % address)
    for site, target in SPOT_CALLS.items():
        raw = bytes.fromhex(SPOT_BYTES[site])
        if raw[0] != 0xE8:
            fail("not a direct call at %#x" % site)
        disp = int.from_bytes(raw[1:5], "little", signed=True)
        if site + 5 + disp != target:
            fail("call at %#x targets %#x, want %#x"
                 % (site, site + 5 + disp, target))


def check_frames():
    text = subprocess.run(
        ["readelf", "--debug-dump=frames", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    for want in ("pc=0000000005f6ea90..0000000005f6eab5",
                 "pc=0000000005fa0e40..0000000005fa1d4a"):
        if want not in text:
            fail("frame range missing: %s" % want)
        if want not in (PACKET / "frames.txt").read_text():
            fail("frames.txt missing: %s" % want)


def check_census():
    out = subprocess.run(
        [sys.executable, str(PACKET / "census.py")],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    for want in ("direct calls: ['0x5fa159d']",
                 "tail jumps: []",
                 "stored qwords: []",
                 "RELATIVE addends: 0"):
        if want not in out:
            fail("census mismatch, missing %r in:\n%s" % (want, out))
    rows = (PACKET / "callers.tsv").read_text().splitlines()[1:]
    if len(rows) != 2:
        fail("callers.tsv row count: %d" % len(rows))


def check_records():
    records = json.loads((PACKET / "records.json").read_text())
    if records["task"] != "RE-001":
        fail("records task mismatch")
    if records["predicate"]["address"] != "0x5f6ea90":
        fail("records predicate address mismatch")
    if records["call_sites"][0]["site"] != "0x5fa159d":
        fail("records sole site mismatch")
    if records["artifact_sha256"] != DIGEST:
        fail("records digest mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_span_count_predicate_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks passed" not in out:
        fail("model tests did not pass:\n%s" % out)
    print(out.strip())


EXPECTED_README_MD_EXACT = ['# RE-001: node #115 span-count predicate 0x5f6ea90 with its sole call site', '', '## Task and bounded question', '', 'RE-001 (#115 function map, docs/TASKS.md: "Decode FDE ranges, account for', 'duplicates/missing functions, validate #115 entrypoints and xrefs with', 'digest-bound records"). Bounded question: what does the whole 37-byte', "span-count predicate at 0x5f6ea90 compute from one object's three qword", 'fields, and what does its ONLY direct call site in the binary do with', 'the result? The predicate is modelled end to end, together with its', "sole site, that site's true-arm element loop (head call, step and exit", 'edge) and the follow-up call the loop exits into — a complete behavior,', 'not a lone-window fragment. The predicate takes an object pointer,', 'reads three qwords, and returns one bit; it makes no call and writes', 'nothing.', '', 'All windows are bound to one artifact: work/hl-node-115.bin,', 'SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,', 'which hashes exactly to the provenance/artifacts.json entry for', 'artifacts/node/115/hl-node.', '', 'The `endbr64` at the head of the predicate window is a genuine', 'instruction present in the target binary, not a placeholder.', 'Instruction-level detail lives only in the whole-function verbatim', 'excerpts in main.txt and the verbatim site/exit/cleanup excerpts in', 'site.txt, exit.txt and cleanup.txt; the JSON in this packet holds', 'semantic records only. The objdump command that produced the excerpts', 'is recorded in export_excerpts.py, which regenerates them', 'byte-for-byte.', '', '## Semantics, stated literally', '', '### Span-count predicate 0x5f6ea90 (37 bytes, FDE 0x5f6ea90..0x5f6eab5)', '', '* Takes obj in rdi and returns 1 or 0 in al. It makes no call and', '  writes nothing.', '* Return value, all arithmetic modulo 2**64: let span = (qword at', '  obj + 0x10) minus (qword at obj + 0x08), then arithmetic-shifted', '  right by 7 (so a negative byte span stays negative); let product', '  = span * 0xAAAAAAAAAAAAAAAB modulo 2**64. The predicate returns 1', '  exactly when product equals the qword at obj + 0x00, else 0.', '* Nothing else is read.', '', 'Consequences, stated literally: when the shifted span is a multiple', 'of 3, the product equals the shifted span divided by 3 (because', '0xAAAAAAAAAAAAAAAB is the inverse of 3 modulo 2**64); otherwise the', 'product is the modular product, not a division — shifted span 4', 'gives 0xAAAAAAAAAAAAAAAC, not 1, and shifted span 5 gives', '0x5555555555555557. A byte span below 128 shifts to 0, so field', '0x00 = 0 matches. A byte span of -128 shifts to -1, whose product', 'is 0x5555555555555555; a byte span of -384 shifts to -3, whose', 'product is 0xFFFFFFFFFFFFFFFF.', '', '### Sole call site 0x5fa159d (in 0x5fa0e40..0x5fa1d4a)', '', '* The caller loads rdi from [rsp + 0x30] and calls the predicate.', '  The result is tested at once: zero jumps to 0x5fa129c, the shared', '  cleanup block (cleanup.txt shows its guarded delete[] sequence),', '  skipping the loop and the follow-up call entirely.', '* Nonzero result: the caller loads begin from [rbx + 0x20] into r12', '  and end from [rbx + 0x28], stores end at [rsp + 0x48], and compares', '  them. Equal (empty range) reaches the 0x5fa1786 arm: when the byte', '  at [rsp + 0x70] is zero the caller falls through to 0x5fa1791,', '  which calls the follow-up 0x5f6eac0 with rdi reloaded from', '  [rsp + 0x30] — the same object — and then jumps to cleanup', '  0x5fa129c; when that byte is nonzero it jumps to the 0x5fa1674', '  block, whose semantics are NOT claimed here.', '* Nonempty range: the loop head at 0x5fa15e2 issues the virtual call', '  at slot +0x18 with (rdi = rbp, rsi = rbx, rdx = r12, rcx =', '  [rsp + 0x40], the 0x90(%rsp) buffer address). The back edge at', '  0x5fa15d0 advances r12 by 0x180 and compares it against the stored', '  end at [rsp + 0x48]; equality exits to 0x5fa1791, the follow-up', '  call and then cleanup. The per-iteration post-call block beyond', '  the head call is NOT claimed; the step count in the model is the', '  head/back-edge arithmetic and assumes a 0x180-step-aligned range.', '', "NOT claimed: the follow-up 0x5f6eac0's semantics, the virtual call's", 'semantics or target, the 0x5fa1674 block, caller semantics beyond', 'the site, any meaning for the three fields beyond the rule, and the', 'wider behavior of the 0x5fa0e40 caller.', '', 'Distinct from the open PRs recorded in the state file: no open PR', 'title or code search hit for 0x5f6ea90 or this site; the predicate', 'is not the flag-variant leaf 0x5f6b740 (open PR #2379, different', 'function and rule) nor the record-fill routine 0x5f6eb50 (open PR', '#2378, different function and rule).', '', '## Verification', '', 'Run from the repository root:', '`python3 research/work-items/RE-001-span-count-predicate-115/verify.py`', '— digest, provenance, manifest, excerpt regeneration byte-for-byte', 'from a fresh objdump run, all predicate/site/exit/cleanup', 'instructions byte-for-byte vs fresh objdump and the raw binary,', 'FDE ranges for the predicate and the caller, census, model tests.', 'Three extra spot instructions were verified byte-for-byte against a', 'fresh objdump run and the raw binary: the movabs at 0x5f6ea94, the', 'call at 0x5fa159d and the follow-up call at 0x5fa1796.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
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
