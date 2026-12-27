"""Checker for the RE-001-record-fill-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-record-fill-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run; routine
instructions byte-for-byte against a fresh objdump run and the raw
binary; the FDE ranges against a fresh frame dump; census
consistency (callers.tsv counts, the single direct call site,
byte-level spot checks of the call); the semantic records; and the
model tests.
Prints ALL CHECKS PASSED on success, else raises.
"""

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
BINARY = ROOT / "work" / "hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOWS = [
    ("main.txt", 0x5F6EB50, 0x5F6EB96),
    ("site.txt", 0x5F95C40, 0x5F95D21),
]

# (address, raw bytes) spot checks, taken from the excerpt byte
# columns and confirmed against the raw binary by this checker
# itself. The whole routine, the site gate/setup/call/post-call
# instructions, and three extra post-call instructions.
SPOT_BYTES = {
    0x5F6EB50: "f30f1efa",
    0x5F6EB54: "488b87d8000000",
    0x5F6EB5B: "48894658",
    0x5F6EB5F: "c6467c01",
    0x5F6EB63: "488b02",
    0x5F6EB66: "80be3401000000",
    0x5F6EB6D: "c6467f01",
    0x5F6EB71: "48894670",
    0x5F6EB75: "7509",
    0x5F6EB77: "c3",
    0x5F6EB80: "53",
    0x5F6EB81: "488b7f40",
    0x5F6EB85: "4889f3",
    0x5F6EB88: "e833e5e1ff",
    0x5F6EB8D: "c6437d01",
    0x5F6EB91: "894360",
    0x5F6EB94: "5b",
    0x5F6EB95: "c3",
    0x5F95C4F: "4889b570f9ffff",
    0x5F95C61: "488b30",
    0x5F95C7A: "80be3501000000",
    0x5F95CCE: "0f298510faffff",
    0x5F95CD5: "750d",
    0x5F95CD7: "80be3401000000",
    0x5F95CDE: "0f84d8070000",
    0x5F95CE4: "488d8520feffff",
    0x5F95CEB: "488d95a8f9ffff",
    0x5F95CF2: "4889df",
    0x5F95CF5: "48898590f9ffff",
    0x5F95CFC: "4c8dad40fdffff",
    0x5F95D03: "e8488efdff",
    0x5F95D08: "488b8570f9ffff",
    0x5F95D0F: "488b8068020000",
    0x5F95D16: "488b5048",
    0x5F95D1A: "488b85f0fcffff",
}

SPOT_CALLS = {
    0x5F95D03: 0x5F6EB50,
}

EXCERPT_OF = {}
for _address in SPOT_BYTES:
    EXCERPT_OF[_address] = ("main.txt" if _address < 0x5F70000
                            else "site.txt")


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
                "site.txt", "frames.txt", "relocations.txt",
                "callers.tsv", "export_excerpts.py", "census.py",
                "verify.py"}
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
            fail("raw binary mismatch at %#x" % address)
    texts = {n: (PACKET / n).read_text() for n in set(EXCERPT_OF.values())}
    for address, hex_bytes in SPOT_BYTES.items():
        text = texts[EXCERPT_OF[address]]
        pattern = r"\s*%x:\s+((?:[0-9a-f]{2} )+(?:[0-9a-f]{2})?)" % address
        match = re.search(pattern, text)
        if not match:
            fail("spot instruction %#x not in excerpt" % address)
        shown = match.group(1).replace(" ", "")
        if shown != hex_bytes:
            fail("excerpt bytes mismatch at %#x: %s != %s"
                 % (address, shown, hex_bytes))
    if "endbr64" not in texts["main.txt"]:
        fail("main excerpt lost its entry instruction")


def check_frames():
    frames = subprocess.run(
        ["readelf", "--debug-dump=frames", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    for needle in ("pc=0000000005f6eb50..0000000005f6eb96",
                   "pc=0000000005d8d0c0..0000000005d8d0c8",
                   "pc=0000000005f95b80..0000000005f98c8d"):
        if needle not in frames:
            fail("FDE range missing: %s" % needle)
        if needle not in (PACKET / "frames.txt").read_text():
            fail("frames.txt missing: %s" % needle)


def check_census():
    proc = subprocess.Popen(
        ["objdump", "-d", str(BINARY)],
        stdout=subprocess.PIPE, text=True)
    pattern = re.compile(
        r"\s*([0-9a-f]+):\s+[0-9a-f ]+\t(call|jmp)\s+(5f6eb50)\b")
    found = {"call": set(), "jmp": set()}
    for line in proc.stdout:
        match = pattern.match(line)
        if match:
            found[match.group(2)].add(int(match.group(1), 16))
    proc.wait()
    if proc.returncode != 0:
        fail("objdump census failed")
    if found["call"] != {0x5F95D03}:
        fail("routine call sites mismatch: %s" % found["call"])
    if found["jmp"] != set():
        fail("routine tail jumps mismatch: %s" % found["jmp"])
    callers = (PACKET / "callers.tsv").read_text().splitlines()
    if callers != ["window\tsite\tkind",
                   "routine\t0x5f95d03\tcall"]:
        fail("callers.tsv mismatch")
    data = BINARY.read_bytes()
    for address, target in SPOT_CALLS.items():
        raw = data[address - 0x1000:address - 0x1000 + 5]
        if raw[0] != 0xE8:
            fail("spot call at %#x is not a direct call" % address)
        rel = int.from_bytes(raw[1:5], "little", signed=True)
        if address + 5 + rel != target:
            fail("spot call at %#x does not target %#x" % (address, target))


def check_records():
    records = json.loads((PACKET / "records.json").read_text())
    if records["artifact_sha256"] != DIGEST:
        fail("records digest mismatch")
    if records["task"] != "RE-001" or records["node"] != 115:
        fail("records task/node mismatch")
    if records["census"]["routine_0x5f6eb50"]["direct_calls"] != [
            "0x5f95d03"]:
        fail("records routine census mismatch")
    if "endbr64" in json.dumps(records):
        fail("records carry instruction-level detail")


def check_model_tests():
    result = subprocess.run(
        [sys.executable, str(ROOT / "tests" / "test_record_fill_115.py")],
        capture_output=True, text=True, cwd=ROOT)
    if result.returncode != 0:
        fail("model tests failed:\n%s%s" % (result.stdout, result.stderr))
    print(result.stdout.strip())


EXPECTED_README_MD_EXACT = ['# RE-001: node #115 record-fill routine 0x5f6eb50 with its sole call site', '', '## Task and bounded question', '', 'RE-001 (#115 function map, docs/TASKS.md: "Decode FDE ranges, account for', 'duplicates/missing functions, validate #115 entrypoints and xrefs with', 'digest-bound records"). Bounded question: what does the whole 70-byte', 'record-fill routine at 0x5f6eb50 do to one destination record, and', 'where does the binary call it? The routine is modelled end to end,', 'together with its ONLY direct call site in the binary (whole-file', "census) and that site's two entry paths — a complete behavior, not a", 'lone-window fragment. The routine takes a source object, a destination', 'record and a pointer to one qword, and makes one conditional call to', 'the callee at 0x5d8d0c0.', '', 'All windows are bound to one artifact: work/hl-node-115.bin,', 'SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,', 'which hashes exactly to the provenance/artifacts.json entry for', 'artifacts/node/115/hl-node.', '', 'The `endbr64` at the head of the routine window is a genuine', 'instruction present in the target binary, not a placeholder.', 'Instruction-level detail lives only in the whole-function verbatim', 'excerpts in main.txt and the verbatim site excerpt in site.txt; the', 'JSON in this packet holds semantic records only. The objdump command', 'that produced the excerpts is recorded in export_excerpts.py, which', 'regenerates them byte-for-byte.', '', '## Semantics, stated literally', '', '### Record-fill routine 0x5f6eb50 (70 bytes, FDE 0x5f6eb50..0x5f6eb96)', '', '* Takes src in rdi, dst in rsi, and a pointer in rdx to one qword.', '  Returns void, makes no call except the conditional callee call', '  below.', '* Always, in order: dst + 0x58 = the qword at src + 0xd8;', '  dst + 0x7c = 1 (one byte); dst + 0x7f = 1 (one byte);', '  dst + 0x70 = the qword at [rdx]. The order of the +0x7c and +0x7f', '  stores relative to the [rdx] load does not matter: no stored', '  field is re-read.', '* Then read the byte at dst + 0x134. When that byte is zero:', '  return at once. No callee call happens, and dst + 0x7d and', '  dst + 0x60 are left exactly as they were.', '* When that byte is nonzero: call the callee at 0x5d8d0c0 with', '  (src + 0x40, dst); then store 1 in the byte at dst + 0x7d and', "  store the callee's 32-bit return value (eax) at dst + 0x60 as a", '  dword. The four bytes at dst + 0x64..0x67 are never written by', '  this routine.', '* Nothing else is read or written by this routine. In particular', '  src + 0x40 is read only on the nonzero-gate arm, so a caller that', '  passes the zero arm never touches it.', '', 'Consequences, stated literally: after the routine, dst + 0x58,', 'dst + 0x70, dst + 0x7c and dst + 0x7f are always set as above,', 'whatever the gate byte was; dst + 0x7d is 1 and dst + 0x60 holds', "the callee's return exactly when the gate byte was nonzero on", 'entry; a zero gate byte leaves dst + 0x7d and dst + 0x60 untouched', 'even when the callee would have returned something.', '', '## Call site (site-only)', '', 'Census (whole-file scan, reproduced by census.py and re-run inside', 'verify.py): routine exactly 1 direct call, 0 tail jumps,', '0 stored qwords, 0 RELATIVE addends.', '', '* 0x5f95d03, inside 0x5f95b80..0x5f98c8d: rdi = rbx (the source', '  object); rsi = the destination record pointer the caller loaded', "  at 0x5f95c61 from [rax], where rax came from the caller's", '  incoming rax + 0x48 at 0x5f95c4b; rdx = the stack address', '  -0x658(%rbp), so the qword the routine stores at dst + 0x70 is', "  the caller's stack slot at -0x658(%rbp). The caller stores a", '  different, earlier record pointer to -0x690(%rbp) at 0x5f95c4f', '  before loading the destination; that saved pointer is not the', "  routine's dst.", '* Entry paths into the call setup at 0x5f95ce4: (a) the jne at', '  0x5f95cd5, whose flags come from an instruction before this', '  excerpt (not claimed); (b) fall-through when that branch is not', '  taken and the byte at dst + 0x134 is nonzero — the caller tests', "  exactly the routine's gate byte at 0x5f95cd7 and jumps to", "  0x5f964bc when it is zero. So on path (b) the routine's taken", '  arm is guaranteed, while on path (a) the gate byte is untested', '  by the caller and either arm may run. Both arms of the routine', '  are reachable from this sole site. (The caller also tests the', '  neighboring byte at dst + 0x135 at 0x5f95c7a; no relation to the', '  gate is claimed.)', '* After the call the caller reloads the saved earlier pointer from', '  -0x690(%rbp) into rax, loads the qword at rax + 0x268, then', '  loads the qword at that result + 0x48 into rdx.', '', '## Not claimed', '', 'Caller semantics beyond the site arguments, entry paths and', "post-call steps above; the callee at 0x5d8d0c0's semantics, and any", "effect it may have on dst beyond returning eax (the routine's own", 'writes after the call are pinned above); any meaning for the', '+0xd8, +0x40, +0x58, +0x60, +0x70, +0x7c, +0x7d, +0x7f or +0x134', "fields beyond the rules above; the contents of the caller's stack", 'slots beyond the offsets read and written; the intervening work of', 'the caller function. This item is distinct from the open PRs that', 'share its caller function (e.g. #2374, whose max-store site', '0x5f9846d is in the same caller but claims a different routine);', 'no address in this item overlaps any open PR.']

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
    sys.exit(main())
