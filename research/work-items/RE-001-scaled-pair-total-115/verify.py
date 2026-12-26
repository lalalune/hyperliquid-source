"""Packet checker for RE-001-scaled-pair-total-115.

Run from the repository root:
    python3 research/work-items/RE-001-scaled-pair-total-115/verify.py

Checks, all against the digest-verified work binary:
1. binary SHA-256 matches provenance/artifacts.json;
2. MANIFEST.sha256 entries match the packet files;
3. the excerpt regenerates byte-identically;
4. sampled instructions match a fresh objdump run and the raw binary
   (including 3 self-check instructions picked for this packet);
5. frames.txt rows match a fresh objdump frames dump;
6. the caller census reproduces records.json;
7. the model test file passes under plain python3.
Prints ALL CHECKS PASSED or the first failure.
"""

import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
BIN = "work/hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

EXCERPTS = [
    ("main-5f09a50.objdump.txt", "0x5f09a50", "0x5f09b07"),
]

SAMPLES = {
    # VA -> expected instruction bytes (objdump text, lowercased, no spaces)
    0x5F09A50: "f30f1efa",  # endbr64
    0x5F09A5F: "488bbf500a0000",  # mov 0xa50(%rdi),%rdi: first subobject
    0x5F09A66: "4c8d2503b3ffff",  # lea sentinel(%rip),%r12
    0x5F09A70: "488b4068",  # mov 0x68(%rax),%rax: slot load
    0x5F09AA9: "ffd0",  # call *%rax: first virtual call
    0x5F09ACF: "488bb3700a0000",  # mov 0xa70(%rbx),%rsi: cap load
    0x5F09ADB: "488b83680a0000",  # mov 0xa68(%rbx),%rax: dividend load
    0x5F09AE2: "4839ee",  # cmp %rbp,%rsi: clamp compare
    0x5F09AE5: "480f46ee",  # cmovbe %rsi,%rbp: take smaller
    0x5F09AF0: "48f7f6",  # div %rsi: scale quotient
    0x5F09AF6: "480fafc5",  # imul %rbp,%rax: scaled value
    0x5F09B00: "ffd1",  # call *%rcx: second virtual call
    # self-check instructions (anti-low-quality gate)
    0x5F09A79: "488bbb580a0000",  # mov 0xa58(%rbx),%rdi: second subobject
    0x5F09AB9: "488b542408",  # mov 0x8(%rsp),%rdx: restore passthrough
    0x5F09B02: "4801c5",  # add %rax,%rbp: accumulate second result
}


def fail(msg):
    print("FAIL:", msg)
    sys.exit(1)


EXPECTED_RELOCATIONS_EXACT = ['Relocations and references for node #115 0x5f09a50 (from readelf and objdump):', '', '- No GOT/RELATIVE slot is read in-window: the window contains no', '  PLT call and no stack-canary check. Its only rip-relative', '  instruction is the lea at 0x5f09a66 computing the sentinel', '  constant 0x5f04d70 itself (an address, not a data load).', '- Indirect calls in-window (2 sites, virtual, by contract only):', "  0x5f09aa9 call *%rax (first subobject's + 0x68 slot) and", "  0x5f09b00 call *%rcx (second subobject's + 0x68 slot).", '- No landing pad: the FDE has CIE 0 and no LSDA, and the window', '  contains no _Unwind_Resume call.', '- Caller census: see records.json (census section) and census.py.']

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if relocations_exact_mismatch(open(_exact_dir / 'relocations.txt').read().splitlines()):
        raise AssertionError('relocations.txt exact mismatch')
    data = open(os.path.join(ROOT, BIN), "rb").read()
    if hashlib.sha256(data).hexdigest() != DIGEST:
        fail("binary digest mismatch")
    prov = json.load(open(os.path.join(ROOT, "provenance/artifacts.json")))
    paths = [f for f in prov["files"] if f["path"] == "artifacts/node/115/hl-node"]
    if not paths or paths[0]["sha256"] != DIGEST:
        fail("provenance digest mismatch")
    records = json.load(open(os.path.join(HERE, "records.json")))
    if records["artifact_sha256"] != DIGEST:
        fail("records digest mismatch")
    # MANIFEST
    manifest = {}
    for line in open(os.path.join(HERE, "MANIFEST.sha256")):
        parts = line.split()
        if len(parts) == 2:
            manifest[parts[1]] = parts[0]
    for name, want in manifest.items():
        got = hashlib.sha256(open(os.path.join(HERE, name), "rb").read()).hexdigest()
        if got != want:
            fail("manifest mismatch for %s" % name)
    # Excerpt regeneration
    fresh = {}
    for name, start, stop in EXCERPTS:
        out = subprocess.run(
            ["objdump", "-d",
             "--start-address=" + start, "--stop-address=" + stop, BIN],
            cwd=ROOT, capture_output=True, text=True, check=True,
        ).stdout
        fresh[name] = out
        saved = open(os.path.join(HERE, name)).read()
        if out != saved:
            fail("excerpt does not regenerate: %s" % name)
    # Sampled instructions byte-for-byte vs fresh objdump and raw binary
    out = "".join(fresh.values())
    for va, want in SAMPLES.items():
        m = re.search(r"^\s*%x:\t([0-9a-f ]+)\t" % va, out, re.M)
        if not m:
            fail("sample %s missing from fresh objdump" % hex(va))
        if m.group(1).replace(" ", "") != want:
            fail("sample %s objdump mismatch" % hex(va))
        off = va - 0x1000  # .text file offset = VA - 0x1000
        if data[off:off + len(bytes.fromhex(want))].hex() != want:
            fail("sample %s raw binary mismatch" % hex(va))
    # Frames rows vs fresh objdump frames dump
    frames = subprocess.run(
        ["objdump", "--dwarf=frames", BIN],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    saved = [ln for ln in open(os.path.join(HERE, "frames.txt")).read().splitlines() if ln]
    for row in saved:
        if row not in frames:
            fail("frames row missing from fresh objdump: %s" % row)
    # Census reproduces records.json
    census = subprocess.run(
        [sys.executable, os.path.join(HERE, "census.py"), BIN],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    blocks = {}
    current = None
    for line in census.splitlines():
        m = re.match(r"target (0x[0-9a-f]+)", line)
        if m:
            current = m.group(1)
            blocks[current] = {}
            continue
        m = re.match(r"  direct calls: (.*)", line)
        if m and current:
            blocks[current]["direct_calls"] = [] if m.group(1) == "(none)" else m.group(1).split()
        m = re.match(r"  tail jumps: (.*)", line)
        if m and current:
            blocks[current]["tail_jumps"] = [] if m.group(1) == "(none)" else m.group(1).split()
        m = re.match(r"  qword hits \(file offsets\): (.*)", line)
        if m and current:
            blocks[current]["qword_hits_file_offsets"] = [] if m.group(1) == "(none)" else m.group(1).split()
        m = re.match(r"  RELATIVE slots: (.*)", line)
        if m and current:
            blocks[current]["relative_slots"] = [] if m.group(1) == "(none)" else m.group(1).split()
    cen = records["census"]["main"]
    got = blocks.get("0x5f09a50")
    if got is None or any(got[k] != cen[k] for k in
                           ("direct_calls", "tail_jumps",
                            "qword_hits_file_offsets", "relative_slots")):
        fail("census mismatch for main: %r" % census)
    # Model tests pass
    tests = subprocess.run(
        [sys.executable, os.path.join(ROOT, "tests",
                                      "test_scaled_pair_total_115.py")],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    if "failed" in tests and "0 failed" not in tests:
        fail("model tests failed:\n%s" % tests)
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
