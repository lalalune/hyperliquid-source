"""Packet checker for RE-001-hash-delegate-c3230-115.

Run from the repository root:
    python3 research/work-items/RE-001-hash-delegate-c3230-115/verify.py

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

SAMPLES = {
    # VA -> expected instruction bytes (objdump text, lowercased, no spaces)
    0x61C3230: "4989fa",  # mov %rdi,%r10: entry, data pointer saved
    0x61C3252: "480faffe",  # imul %rsi,%rdi: acc = len * PRIME64_1
    0x61C3277: "48f7e2",  # mul %rdx: first lane-pair multiply
    0x61C33E9: "81fb8f000000",  # cmp $0x8f,%ebx: middle-loop gate
    0x61C33F8: "488d350cab7bfa",  # lea: middle-loop secret pointer
    0x61C3465: "48f7e1",  # mul %rcx: final pair multiply
    0x61C3490: "c3",  # ret
    # self-check instructions (anti-low-quality gate)
    0x61C327A: "41c1fb04",  # sar $0x4,%r11d: nbRounds = len >> 4
    0x61C3408: "488b46f8",  # mov -0x8(%rsi),%rax: loop secret low read
    0x61C3441: "498d741af0",  # lea -0x10(%r10,%rbx,1),%rsi: final pair
}


def fail(msg):
    print("FAIL:", msg)
    sys.exit(1)


EXPECTED_CALLERS_TSV_EXACT = ['site\ttarget\tcaller_fde\tkind', "0x61c3750\t0x61c3230\t0x61c3530..0x61c389d\ttail jump (the parent hash callee's delegation for lengths 129..240; data/length/seed already in the argument registers)", '0x61c3a97\t0x61c3230\t0x61c38a0..0x61c3bb9\ttail jump (a sibling hash body; at the site the length was compared against 0xf0 and edx was zeroed, so this entry always passes seed 0)']

def callers_tsv_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CALLERS_TSV_EXACT else 'callers.tsv'

EXPECTED_RELOCATIONS_TXT_EXACT = ['(none): the window reads no GOT or RELATIVE slot and contains no', 'call instruction. Its only rip-relative reference is the lea at', '0x61c33f8, which loads 0x97df0b — the middle loop then reads its', 'two secret qwords per stripe at [ptr-8] and [ptr], i.e. the', '192-byte table at 0x97df00 in .rodata read at offset 3 + 16*k.', "The opening stripes and the final pair use the same table's", 'entries as immediates and make no memory reference to it. The', 'caller census likewise finds no stored qword of 0x61c3230', 'anywhere in the file and no RELATIVE slot whose addend is', '0x61c3230; the only entries are the two tail jumps in', 'callers.tsv.']

def relocations_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_TXT_EXACT else 'relocations.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if callers_tsv_exact_mismatch(open(_exact_dir / 'callers.tsv').read().splitlines()):
        raise AssertionError('callers.tsv exact mismatch')
    if relocations_txt_exact_mismatch(open(_exact_dir / 'relocations.txt').read().splitlines()):
        raise AssertionError('relocations.txt exact mismatch')
    data = open(os.path.join(ROOT, BIN), "rb").read()
    if hashlib.sha256(data).hexdigest() != DIGEST:
        fail("binary digest mismatch")
    prov = json.load(open(os.path.join(ROOT, "provenance/artifacts.json")))
    paths = [f for f in prov["files"] if f["path"] == "artifacts/node/115/hl-node"]
    if not paths or paths[0]["sha256"] != DIGEST:
        fail("provenance digest mismatch")
    records = json.load(open(os.path.join(HERE, "records.json")))
    if records["window"]["artifact_sha256"] != DIGEST:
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
    out = subprocess.run(
        ["objdump", "-d", "--start-address=0x61c3230",
         "--stop-address=0x61c3491", BIN],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    saved = open(os.path.join(HERE, "main.txt")).read()
    if out != saved:
        fail("excerpt does not regenerate")
    # Sampled instructions byte-for-byte vs fresh objdump and raw binary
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
    m = re.search(r"direct calls: (.*)", census)
    calls = [] if m.group(1) == "(none)" else m.group(1).split()
    m = re.search(r"tail jumps: (.*)", census)
    tails = [] if m.group(1) == "(none)" else m.group(1).split()
    m = re.search(r"qword hits \(file offsets\): (.*)", census)
    hits = [] if m.group(1) == "(none)" else m.group(1).split()
    m = re.search(r"RELATIVE slots: (.*)", census)
    slots = [] if m.group(1) == "(none)" else m.group(1).split()
    cen = records["census"]
    if (calls != cen["direct_calls"] or tails != cen["tail_jumps"]
            or hits != cen["qword_hits_file_offsets"]
            or slots != cen["relative_slots"]):
        fail("census mismatch: %r" % census)
    # Model tests pass
    test = subprocess.run(
        [sys.executable, "tests/test_hash_delegate_c3230_115.py"],
        cwd=ROOT, capture_output=True, text=True,
    )
    if test.returncode != 0:
        fail("model tests failed:\n%s%s" % (test.stdout, test.stderr))
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
