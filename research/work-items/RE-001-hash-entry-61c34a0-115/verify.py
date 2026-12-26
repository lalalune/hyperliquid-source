"""Packet checker for RE-001-hash-entry-61c34a0-115.

Run from the repository root:
    python3 research/work-items/RE-001-hash-entry-61c34a0-115/verify.py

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
    0x61C34A0: "f30f1efa",  # endbr64: window entry
    0x61C34A4: "69c693a7a4c6",  # imul $0xc6a4a793,%esi,%eax: length fold
    0x61C34B2: "31d0",  # xor %edx,%eax: seed fold
    0x61C34C0: "0342fc",  # add -0x4(%rdx),%eax: word add
    0x61C34C7: "69c893a7a4c6",  # imul $0xc6a4a793,%eax,%ecx: word step
    0x61C3500: "0fbe5702",  # movsbl 0x2(%rdi),%edx: tail byte 2
    0x61C3512: "0fbe17",  # movsbl (%rdi),%edx: tail byte 0
    0x61C3517: "69d293a7a4c6",  # imul $0xc6a4a793,%edx,%edx: final mix
    0x61C3524: "c3",  # ret
    # self-check instructions (anti-low-quality gate)
    0x61C34CF: "c1e810",  # shr $0x10,%eax: word-step xor shift
    0x61C34DD: "4883e6fc",  # and $0xfffffffffffffffc,%rsi: tail alignment
    0x61C351F: "c1e818",  # shr $0x18,%eax: final-mix xor shift
}


def fail(msg):
    print("FAIL:", msg)
    sys.exit(1)


EXPECTED_RELOCATIONS_TXT_EXACT = ['(none): the window contains no call instruction, reads no GOT', 'or RELATIVE slot and makes no rip-relative reference at all --', 'it is pure arithmetic over the input buffer. The caller census', 'likewise finds no stored qword of 0x61c34a0 anywhere in the', 'file and no RELATIVE slot whose addend is 0x61c34a0; the only', 'entries are the 26 direct calls in callers.tsv.']

def relocations_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_TXT_EXACT else 'relocations.txt'

EXPECTED_CALLERS_TSV_EXACT = ['site\ttarget\tcaller_fde\tkind', '0x5f08dd5\t0x61c34a0\t0x5f08c40..0x5f09047\tdirect call', '0x5f09180\t0x61c34a0\t0x5f09050..0x5f09850\tdirect call', '0x5f0d2e1\t0x61c34a0\t0x5f0d050..0x5f0d704\tdirect call', '0x5f0d43d\t0x61c34a0\t0x5f0d050..0x5f0d704\tdirect call', "0x5f0da73\t0x61c34a0\t0x5f0d740..0x5f0e2c7\tdirect call (RE-014-batch-lookup-115's per-view hash: seed 0xbc9f1d34)", "0x5f0e695\t0x61c34a0\t0x5f0e660..0x5f0e85f\tdirect call (RE-001-hash-find-insert-115's hash call: key pointer, key length, seed 0x18d)", '0x5f0eb87\t0x61c34a0\t0x5f0e890..0x5f0f37e\tdirect call', '0x5f0eea7\t0x61c34a0\t0x5f0e890..0x5f0f37e\tdirect call', '0x5f0f0bc\t0x61c34a0\t0x5f0e890..0x5f0f37e\tdirect call', '0x5f0f21b\t0x61c34a0\t0x5f0e890..0x5f0f37e\tdirect call', '0x612bf6a\t0x61c34a0\t0x612be80..0x612c027\tdirect call', '0x612c1ec\t0x61c34a0\t0x612c060..0x612c3d0\tdirect call', '0x612caca\t0x61c34a0\t0x612ca80..0x612cc47\tdirect call', '0x612ce6c\t0x61c34a0\t0x612ce50..0x612ce89\tdirect call', '0x612d821\t0x61c34a0\t0x612d7b0..0x612d929\tdirect call', '0x612d947\t0x61c34a0\t0x612d930..0x612d9e4\tdirect call', '0x61365e9\t0x61c34a0\t0x61365c0..0x6136645\tdirect call', '0x618ef88\t0x61c34a0\t0x618ecf0..0x618fbbe\tdirect call', '0x61989f6\t0x61c34a0\t0x6198900..0x6198ce2\tdirect call', '0x619c44e\t0x61c34a0\t0x619c330..0x619c4be\tdirect call', '0x619d834\t0x61c34a0\t0x619d700..0x619de79\tdirect call', '0x619e28b\t0x61c34a0\t0x619e140..0x619eb7b\tdirect call', '0x619e306\t0x61c34a0\t0x619e140..0x619eb7b\tdirect call', '0x61a02a6\t0x61c34a0\t0x619fe30..0x61a0bc8\tdirect call', '0x61a052b\t0x61c34a0\t0x619fe30..0x61a0bc8\tdirect call', '0x61a073c\t0x61c34a0\t0x619fe30..0x61a0bc8\tdirect call']

def callers_tsv_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CALLERS_TSV_EXACT else 'callers.tsv'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if relocations_txt_exact_mismatch(open(_exact_dir / 'relocations.txt').read().splitlines()):
        raise AssertionError('relocations.txt exact mismatch')
    if callers_tsv_exact_mismatch(open(_exact_dir / 'callers.tsv').read().splitlines()):
        raise AssertionError('callers.tsv exact mismatch')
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
        ["objdump", "-d", "--start-address=0x61c34a0",
         "--stop-address=0x61c3525", BIN],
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
        [sys.executable, "tests/test_hash_entry_61c34a0_115.py"],
        cwd=ROOT, capture_output=True, text=True,
    )
    if test.returncode != 0:
        fail("model tests failed:\n%s%s" % (test.stdout, test.stderr))
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
