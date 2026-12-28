"""Checker for the RE-001-element-visit-reset-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-element-visit-reset-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run;
routine and site instructions byte-for-byte against the raw
binary; the FDE ranges against a fresh frame dump; census
consistency (callers.tsv counts, the two direct call sites,
byte-level spot checks of the calls); the semantic records;
and the model tests.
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
    ("main.txt", 0x5F6EAC0, 0x5F6EB13),
    ("site1.txt", 0x5F7636D, 0x5F76392),
    ("site2.txt", 0x5FA1786, 0x5FA17A0),
]

SPOT_BYTES = {
    0x5F6EAC0: "f30f1efa",
    0x5F6EAC4: "4155",
    0x5F6EAC6: "4154",
    0x5F6EAC8: "55",
    0x5F6EAC9: "53",
    0x5F6EACA: "4883ec08",
    0x5F6EACE: "4c8b6f08",
    0x5F6EAD2: "4c8b6710",
    0x5F6EAD6: "48c70700000000",
    0x5F6EADD: "4d39e5",
    0x5F6EAE0: "7426",
    0x5F6EAE2: "4889fd",
    0x5F6EAE5: "4c89eb",
    0x5F6EAE8: "0f1f840000000000",
    0x5F6EAF0: "4889df",
    0x5F6EAF3: "4881c380010000",
    0x5F6EAFA: "e8f12bdeff",
    0x5F6EAFF: "4939dc",
    0x5F6EB02: "75ec",
    0x5F6EB04: "4c896d10",
    0x5F6EB08: "4883c408",
    0x5F6EB0C: "5b",
    0x5F6EB0D: "5d",
    0x5F6EB0E: "415c",
    0x5F6EB10: "415d",
    0x5F6EB12: "c3",
    0x5F7636D: "498bbfc0020000",
    0x5F76374: "4885ff",
    0x5F76377: "0f844afcffff",
    0x5F7637D: "c6872103000000",
    0x5F76384: "4883c718",
    0x5F76388: "e83387ffff",
    0x5F7638D: "e935fcffff",
    0x5FA1786: "807c247000",
    0x5FA178B: "0f85e3feffff",
    0x5FA1791: "488b7c2430",
    0x5FA1796: "e825d3fcff",
    0x5FA179B: "e9fcfaffff"
}

SPOT_CALLS = {
    0x5F76388: 0x5F6EAC0,
    0x5FA1796: 0x5F6EAC0,
    0x5F6EAFA: 0x5D516F0,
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
                "site1.txt", "site2.txt", "frames.txt",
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
    for want in ("pc=0000000005f6eac0..0000000005f6eb13",
                 "pc=0000000005d516f0..0000000005d519c5",
                 "pc=0000000005f75b10..0000000005f763fe",
                 "pc=0000000005fa0e40..0000000005fa1d4a"):
        if want not in text:
            fail("frame range missing: %s" % want)
        if want not in (PACKET / "frames.txt").read_text():
            fail("frames.txt missing: %s" % want)


def check_census():
    out = subprocess.run(
        [sys.executable, str(PACKET / "census.py")],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    for want in ("direct calls: ['0x5f76388', '0x5fa1796']",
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
    if records["routine"]["address"] != "0x5f6eac0":
        fail("records routine address mismatch")
    if [s["site"] for s in records["call_sites"]] != ["0x5f76388", "0x5fa1796"]:
        fail("records call sites mismatch")
    if records["artifact_sha256"] != DIGEST:
        fail("records digest mismatch")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_element_visit_reset_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    if "checks passed" not in out:
        fail("model tests did not pass:\n%s" % out)
    print(out.strip())


EXPECTED_README_MD_EXACT = ['# RE-001: node #115 element-visit-and-reset routine 0x5f6eac0 with its two call sites', '', '## Task and bounded question', '', 'RE-001 (#115 function map, docs/TASKS.md: "Decode FDE ranges, account for', 'duplicates/missing functions, validate #115 entrypoints and xrefs with', 'digest-bound records"). Bounded question: what does the whole 83-byte', "routine at 0x5f6eac0 do to one object's three qword fields, and what do", 'its ONLY two direct call sites in the binary do with it? The routine is', 'modelled end to end, together with both sites — a complete behavior,', 'not a lone-window fragment. The routine takes an object pointer, visits', "each element of the object's range once, then resets the range to", 'empty; it returns void.', '', 'All windows are bound to one artifact: work/hl-node-115.bin,', 'SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,', 'which hashes exactly to the provenance/artifacts.json entry for', 'artifacts/node/115/hl-node.', '', 'The `endbr64` at the head of the routine window is a genuine', 'instruction present in the target binary, not a placeholder.', 'Instruction-level detail lives only in the whole-function verbatim', 'excerpts in main.txt and the verbatim site excerpts in site1.txt and', 'site2.txt; the JSON in this packet holds semantic records only. The', 'objdump command that produced the excerpts is recorded in', 'export_excerpts.py, which regenerates them byte-for-byte.', '', '## Semantics, stated literally', '', '### Element-visit-and-reset routine 0x5f6eac0 (83 bytes, FDE 0x5f6eac0..0x5f6eb13)', '', '* Takes obj in rdi and returns void. Its only callee is 0x5d516f0', "  (FDE 0x5d516f0..0x5d519c5), called once per element; that callee's", '  own semantics are NOT claimed here, only its call contract: one', '  argument, rdi = the cursor element pointer, and its return value', '  is discarded.', '* At entry it reads begin = the qword at obj + 0x08 and end = the', '  qword at obj + 0x10, then immediately stores 0 at obj + 0x00 —', '  before any visit call, and also on the empty path.', '* If begin == end it jumps straight to the epilogue: no visit call,', '  and obj + 0x10 is left equal to begin (it already is).', '* Otherwise it loops from the head at 0x5f6eaf0: each pass calls the', '  callee with the cursor, advances the cursor by 0x180 at', '  0x5f6eaf3, and repeats while the cursor differs from end (back', '  edge 0x5f6eb02). When the cursor equals end it stores the original', '  begin at obj + 0x10 (0x5f6eb04) and returns. The qword at', '  obj + 0x08 is never written.', '* Net effect, for a 0x180-step-aligned range: every element pointer', '  begin + k * 0x180, k = 0 .. (end - begin) / 0x180 - 1, is visited', '  exactly once in increasing order; afterwards obj + 0x00 is 0 and', '  obj + 0x10 equals obj + 0x08, so the range is empty. Nothing else', '  is read or written.', '', 'Assumption, stated explicitly: the model assumes the range is', '0x180-step-aligned (end minus begin is a non-negative multiple of', '0x180). The literal loop advances by 0x180 until the cursor equals', 'end, so an unaligned or inverted range does not terminate on the', 'first pass in the way the aligned model describes; the tool raises', 'for such ranges instead of silently modelling them.', '', '### Call site 0x5f76388 (in 0x5f75b10..0x5f763fe)', '', '* The caller loads rdi from [r15 + 0x2c0]. A zero pointer jumps', '  away at 0x5f76377 and never reaches the call.', '* On a nonzero pointer the caller stores byte 0 at [rdi + 0x321] on', '  the unshifted pointer, adds 0x18 to rdi, and calls the routine', "  with the shifted pointer — so the routine's obj is the loaded", "  pointer plus 0x18, and the routine zeroes that object's + 0x00", "  field (the loaded pointer's + 0x18 field) and resets its", "  + 0x10 field (the loaded pointer's + 0x28 field).", '* After the call the caller jumps at once to 0x5f75fc7; no result', '  is read because the routine returns void. Caller semantics beyond', '  this site are NOT claimed.', '', '### Call site 0x5fa1796 (in 0x5fa0e40..0x5fa1d4a)', '', '* The caller loads rdi from [rsp + 0x30] — the same object the', '  0x5f6ea90 span-count predicate received (open PR #2380) — and', '  calls the routine. This site is reached from two edges: the', '  empty-range arm 0x5fa1786 when the stack byte at [rsp + 0x70] is', "  zero, and the loop-exit edge 0x5fa1791 after the predicate's", '  true-arm element loop finishes.', '* After the call the caller jumps at once to the shared cleanup', '  block 0x5fa129c; no result is read because the routine returns', '  void. Caller semantics beyond this site are NOT claimed.', '', "NOT claimed: the 0x5d516f0 callee's semantics or effects, caller", 'semantics beyond the two sites, any meaning for the + 0x00/+ 0x08/', '+ 0x10 fields beyond the rule, and what the visited elements', 'denote.', '', 'Distinct from the open PRs recorded in the state file: no open PR', 'title or code search hit for 0x5f6eac0; the routine is not the', '0x5f6ea90 predicate (open PR #2380, a different function that only', 'reads the same three fields) nor the drain drivers at', '0x5f14000/0x5f14180/0x5f140c0 (open PRs #2236/#2242/#2244, different', 'functions and addresses).', '', '## Verification', '', 'Run from the repository root:', '`python3 research/work-items/RE-001-element-visit-reset-115/verify.py`', '— digest, provenance, manifest, excerpt regeneration byte-for-byte', 'from a fresh objdump run, all routine and site instructions', 'byte-for-byte vs fresh objdump and the raw binary, FDE ranges for', 'the routine, the callee and both caller functions, census, model', 'tests. Three extra spot instructions were verified byte-for-byte', 'against a fresh objdump run and the raw binary: the visit call at', '0x5f6eafa, the site-1 call at 0x5f76388 and the site-2 call at', '0x5fa1796.']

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
