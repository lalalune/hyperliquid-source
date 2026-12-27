"""Checker for the RE-001-indexed-call-loop-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-indexed-call-loop-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run; driver
instructions byte-for-byte against a fresh objdump run and the raw
binary; the FDE ranges against a fresh frame dump; census
consistency (callers.tsv counts, both direct call sites, byte-level
spot checks of call sites); the semantic records; and the model
tests.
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
    ("main.txt", 0x5F6B520, 0x5F6B581),
    ("caller-site.txt", 0x5D60780, 0x5D607AE),
]

# (address, raw bytes) spot checks, taken from the excerpt byte
# columns and confirmed against the raw binary by this checker
# itself. Driver entry, count load, empty-arm jump, flag
# zero-extension, index copy, index increment, loop call, loop
# compare, loop jump, and the caller's call site.
SPOT_BYTES = {
    0x5F6B520: "f30f1efa",
    0x5F6B524: "8b4754",
    0x5F6B529: "7e55",
    0x5F6B53C: "450fb6e0",
    0x5F6B550: "4189d8",
    0x5F6B562: "83c301",
    0x5F6B565: "e896faffff",
    0x5F6B56A: "395d54",
    0x5F6B56D: "7fe1",
    0x5D607A9: "e872ad2000",
}

# (call site, expected target) byte-level spot checks: the driver's
# sole call site and the callee's sole call site.
SPOT_CALLS = {
    0x5D607A9: 0x5F6B520,
    0x5F6B565: 0x5F6B000,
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
    expected = {"README.md", "records.json", "main.txt", "caller-site.txt",
                "frames.txt", "relocations.txt", "callers.tsv",
                "export_excerpts.py", "census.py", "verify.py"}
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
    excerpt = (PACKET / "main.txt").read_text()
    site = (PACKET / "caller-site.txt").read_text()
    for address, hex_bytes in SPOT_BYTES.items():
        text = site if address == 0x5D607A9 else excerpt
        pattern = r"\s*%x:\s+((?:[0-9a-f]{2} )+)" % address
        match = re.search(pattern, text)
        if not match:
            fail("spot instruction %#x not in excerpt" % address)
        shown = match.group(1).replace(" ", "")
        if shown != hex_bytes:
            fail("excerpt bytes mismatch at %#x: %s != %s"
                 % (address, shown, hex_bytes))
    if "endbr64" not in excerpt:
        fail("main excerpt lost its entry instruction")


def check_frames():
    frames = subprocess.run(
        ["readelf", "--debug-dump=frames", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    for needle in ("pc=0000000005f6b520..0000000005f6b581",
                   "pc=0000000005f6b000..0000000005f6b516",
                   "pc=0000000005d60580..0000000005d60837"):
        if needle not in frames:
            fail("FDE range missing: %s" % needle)
        if needle not in (PACKET / "frames.txt").read_text():
            fail("frames.txt missing: %s" % needle)


def check_census():
    proc = subprocess.Popen(
        ["objdump", "-d", str(BINARY)],
        stdout=subprocess.PIPE, text=True)
    pattern = re.compile(
        r"\s*([0-9a-f]+):\s+[0-9a-f ]+\t(call|jmp)\s+(5f6b520|5f6b000)\b")
    found = {0x5F6B520: {"call": set(), "jmp": set()},
             0x5F6B000: {"call": set(), "jmp": set()}}
    for line in proc.stdout:
        match = pattern.match(line)
        if match:
            found[int(match.group(3), 16)][match.group(2)].add(
                int(match.group(1), 16))
    proc.wait()
    if proc.returncode != 0:
        fail("objdump census failed")
    if found[0x5F6B520]["call"] != {0x5D607A9}:
        fail("driver call sites mismatch: %s" % found[0x5F6B520]["call"])
    if found[0x5F6B000]["call"] != {0x5F6B565}:
        fail("callee call sites mismatch: %s" % found[0x5F6B000]["call"])
    if found[0x5F6B520]["jmp"] or found[0x5F6B000]["jmp"]:
        fail("unexpected tail jumps")
    callers = (PACKET / "callers.tsv").read_text().splitlines()
    if callers != ["window\tsite\tkind",
                   "indexed_call_loop\t0x5d607a9\tcall",
                   "callee\t0x5f6b565\tcall"]:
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
    if records["census"]["driver_0x5f6b520"]["direct_calls"] != ["0x5d607a9"]:
        fail("records driver census mismatch")
    if records["census"]["callee_0x5f6b000"]["direct_calls"] != ["0x5f6b565"]:
        fail("records callee census mismatch")
    if "endbr64" in json.dumps(records):
        fail("records carry instruction-level detail")


def check_model_tests():
    result = subprocess.run(
        [sys.executable, str(ROOT / "tests" / "test_indexed_call_loop_115.py")],
        capture_output=True, text=True, cwd=ROOT)
    if result.returncode != 0:
        fail("model tests failed:\n%s\n%s" % (result.stdout, result.stderr))


EXPECTED_README_MD_EXACT = ['# RE-001: node #115 indexed call loop 0x5f6b520 with its sole caller site', '', '## Task and bounded question', '', 'RE-001 (#115 function map, docs/TASKS.md: "Decode FDE ranges, account for', 'duplicates/missing functions, validate #115 entrypoints and xrefs with', 'digest-bound records"). Bounded question: what is the exact call', 'sequence of the small loop driver at 0x5f6b520 — how many times it', 'calls its callee, with what arguments, in what order, and when it', 'stops — given that its callee 0x5f6b000 is a large tangled function', 'that this item does not model.', '', 'This is a whole function, end to end — a complete behavior, not a', 'lone-window fragment: the driver plus its sole caller site (the one', 'place that invokes it) plus the exact call contract of its callee,', "which is the driver's only observable effect.", '', '## Windows', '', '* Driver 0x5f6b520..0x5f6b581 (97 bytes, FDE range as shown in', '  frames.txt). The whole window is the item. It contains no landing', '  pads: the two `ret` instructions are the loop-exit epilogue', '  (0x5f6b57d, reached after the loop) and the empty-count early', '  return (0x5f6b580, reached before any register is pushed).', '* Callee 0x5f6b000..0x5f6b516 (1302 bytes, FDE range as shown in', '  frames.txt). Referenced window only: its semantics are NOT', '  claimed. Its sole direct call site in the whole binary is the', "  driver's loop site 0x5f6b565, so every invocation of the callee", '  from this driver is accounted for by this item.', '* Caller function 0x5d60580..0x5d60837 (FDE range as shown in', '  frames.txt). Site only: its semantics are NOT claimed. Its call', "  site 0x5d607a9 is the driver's sole direct call site in the whole", '  binary. caller-site.txt is the verbatim site excerpt', '  0x5d60780..0x5d607ae (argument setup plus the call itself), not', '  the whole caller function.', '', 'The windows are bound to one artifact: work/hl-node-115.bin,', 'SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,', 'which hashes exactly to the provenance/artifacts.json entry for', 'artifacts/node/115/hl-node.', '', 'The excerpts are verbatim objdump output, produced with:', '', '    objdump -d --start-address=0x5f6b520 --stop-address=0x5f6b581 work/hl-node-115.bin', '    objdump -d --start-address=0x5d60780 --stop-address=0x5d607ae work/hl-node-115.bin', '', 'and regenerated byte-for-byte by export_excerpts.py. Instruction', 'mnemonics such as `endbr64` are genuine instructions present in the', 'target binary, not placeholders: verify.py re-checks nine driver', 'instructions byte-for-byte against a fresh objdump run and against', 'the raw binary bytes.', '', '## Semantics, stated literally', '', 'The driver takes (obj, a, b, c, flag) in (rdi, rsi, rdx, rcx, r8b)', 'and returns nothing.', '', '* Count: signed 32-bit value at obj + 0x54, read at entry', '  (0x5f6b524) and re-read after every callee call (0x5f6b56a).', '* Empty arm: count <= 0 at entry returns at once (0x5f6b529 jumps', '  to the early `ret` at 0x5f6b580). No callee call, no other field', '  read, no register pushed.', '* Otherwise the driver saves obj, a, b, c and the flag byte in', '  callee-saved registers (rbp, r15, r14, r13, r12d — the flag is', '  zero-extended from its low byte only, 0x5f6b53c, so upper bits', '  of r8 are ignored) and loops with index ebx starting at 0:', '  * Each iteration calls callee 0x5f6b000 at site 0x5f6b565 with', '    (rdi = obj, rsi = a, rdx = b, rcx = c, r9d = flag,', '    r8d = index). The same a, b, c and flag go to every call;', '    only the index changes, in order 0, 1, 2, ....', '  * After the call the index is already incremented (the add at', '    0x5f6b562 runs before the call, after the index was copied', '    to r8d), and the loop continues exactly while the re-read', '    count is strictly greater than the incremented index, signed', '    comparison (0x5f6b56a, 0x5f6b56d).', '* Consequence, stated exactly: with a stable count N > 0 the', '  driver makes exactly N calls, indices 0..N-1. Because the count', '  is re-read after every call, a callee that raises the count', '  extends the run (further indices are called) and a callee that', '  lowers it to at most the next index ends the run early; the', '  model reproduces this because the callee receives the mutable', '  object.', '', '## Caller site (site only, caller semantics NOT claimed)', '', '* Sole direct call site of the driver: 0x5d607a9, inside function', '  0x5d60580..0x5d60837. At the site the arguments are', '  (rdi = qword at [r12 + 0x18], rsi = rbx, rdx = rbp + 0x838,', '  rcx = r14, r8b = stack byte at rsp + 0x24).', '* Site conditions visible in the excerpt: the call is reached', '  only when the stack byte at rsp + 0x40 is zero (0x5d60780,', '  jne skips the region) and the dword at [rbx + 0x28] is not 3', '  (0x5d6078b, je skips the call). Nothing else about the caller', '  function is claimed.', '', '## What is NOT claimed', '', "* The callee 0x5f6b000's semantics: what it does with its", '  arguments, what it writes to obj, or why it might change the', '  count. The model takes it as an oracle callable.', "* The caller function's semantics beyond the site conditions", '  above, and the meaning of its registers (r12, rbx, rbp, r14)', '  beyond the argument values they supply at the site.', '* Any meaning for the arguments a, b, c, the flag byte, or the', '  count field beyond the loop bound they implement here.', '* Any effect of the callee on obj fields other than the count at', '  +0x54, which is the only field the driver re-reads.', '', '## Census (reproduced by census.py)', '', '* Driver 0x5f6b520: exactly 1 direct call (0x5d607a9), 0 tail', '  jumps, 0 stored qwords, 0 RELATIVE addends.', '* Callee 0x5f6b000: exactly 1 direct call (0x5f6b565, the', "  driver's loop site), 0 tail jumps, 0 stored qwords, 0 RELATIVE", '  addends.']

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
