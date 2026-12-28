"""Packet checker for RE-001-hash-callee-61c3530-115.

Run from the repository root:
    python3 research/work-items/RE-001-hash-callee-61c3530-115/verify.py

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
    0x61C3530: "f30f1efa",  # endbr64
    0x61C353A: "4883fe10",  # cmp $0x10,%rsi: length dispatch bound
    0x61C3564: "49330a",  # xor (%r10),%rcx: first lane read
    0x61C3575: "48f7e7",  # mul %rdi: 9..16 arm multiply
    0x61C35A8: "4881fe80000000",  # cmp $0x80,%rsi: delegation bound
    0x61C3740: "4c89d7",  # mov %r10,%rdi: delegation gate
    0x61C3750: "e9dbfaffff",  # jmp 0x61c3230 (lengths 129..240)
    0x61C3808: "e9a3f4ffff",  # jmp 0x61c2cb0 (lengths 241+)
    # self-check instructions (anti-low-quality gate)
    0x61C3779: "410fb61402",  # movzbl (%r10,%rax,1),%edx: 1..3 arm mid byte
    0x61C3824: "488d0c10",  # lea (%rax,%rdx,1),%rcx: length-0 arm
    0x61C36CE: "49f7e0",  # mul %r8: final pair multiply
}


def fail(msg):
    print("FAIL:", msg)
    sys.exit(1)


EXPECTED_CALLERS_TSV_EXACT = ['site\ttarget\tcaller_fde\tkind', '0x5f0775f\t0x61c3530\t0x5f07670..0x5f081cb\tcall', '0x5f07780\t0x61c3530\t0x5f07670..0x5f081cb\tcall', '0x5f077a4\t0x61c3530\t0x5f07670..0x5f081cb\tcall', '0x5f077cd\t0x61c3530\t0x5f07670..0x5f081cb\tcall', '0x5f09d83\t0x61c3530\t0x5f09b10..0x5f09e84\tcall', '0x5f09d9c\t0x61c3530\t0x5f09b10..0x5f09e84\tcall', '0x5f09dbe\t0x61c3530\t0x5f09b10..0x5f09e84\tcall', '0x5f09dd8\t0x61c3530\t0x5f09b10..0x5f09e84\tcall', '0x5f09f3f\t0x61c3530\t0x5f09e90..0x5f09faf\tcall', '0x5f09f5c\t0x61c3530\t0x5f09e90..0x5f09faf\tcall', '0x5f09f76\t0x61c3530\t0x5f09e90..0x5f09faf\tcall', '0x5f09f9a\t0x61c3530\t0x5f09e90..0x5f09faf\tcall', '0x5f0f772\t0x61c3530\t0x5f0f3d0..0x5f0f8c1\tcall', '0x5f0f79e\t0x61c3530\t0x5f0f3d0..0x5f0f8c1\tcall', '0x5f0fd5b\t0x61c3530\t0x5f0f930..0x5f10134\tcall', '0x5f0fd79\t0x61c3530\t0x5f0f930..0x5f10134\tcall', '0x5f0fda0\t0x61c3530\t0x5f0f930..0x5f10134\tcall', '0x5f0fdc0\t0x61c3530\t0x5f0f930..0x5f10134\tcall', '0x5f0fe9d\t0x61c3530\t0x5f0f930..0x5f10134\tcall', '0x5f0feb9\t0x61c3530\t0x5f0f930..0x5f10134\tcall', '0x5f1f88f\t0x61c3530\t0x5f1f730..0x5f1f96e\tcall', '0x5f1f8a4\t0x61c3530\t0x5f1f730..0x5f1f96e\tcall', '0x5fb7105\t0x61c3530\t0x5fb70e0..0x5fb7131\tcall', '0x5fb7119\t0x61c3530\t0x5fb70e0..0x5fb7131\tcall', '0x5fb715b\t0x61c3530\t0x5fb7140..0x5fb71a5\tcall', '0x5fb7175\t0x61c3530\t0x5fb7140..0x5fb71a5\tcall', '0x5fb7191\t0x61c3530\t0x5fb7140..0x5fb71a5\tcall', '0x5fb8023\t0x61c3530\t0x5fb7fe0..0x5fb80eb\tcall', '0x5fb8041\t0x61c3530\t0x5fb7fe0..0x5fb80eb\tcall', '0x5fb805b\t0x61c3530\t0x5fb7fe0..0x5fb80eb\tcall', '0x5fb8079\t0x61c3530\t0x5fb7fe0..0x5fb80eb\tcall', '0x5fb8133\t0x61c3530\t0x5fb80f0..0x5fb81fb\tcall', '0x5fb8151\t0x61c3530\t0x5fb80f0..0x5fb81fb\tcall', '0x5fb816b\t0x61c3530\t0x5fb80f0..0x5fb81fb\tcall', '0x5fb8189\t0x61c3530\t0x5fb80f0..0x5fb81fb\tcall', '0x5fb8243\t0x61c3530\t0x5fb8200..0x5fb830b\tcall', '0x5fb8261\t0x61c3530\t0x5fb8200..0x5fb830b\tcall', '0x5fb827b\t0x61c3530\t0x5fb8200..0x5fb830b\tcall', '0x5fb8299\t0x61c3530\t0x5fb8200..0x5fb830b\tcall', '0x5fb8353\t0x61c3530\t0x5fb8310..0x5fb841b\tcall', '0x5fb8371\t0x61c3530\t0x5fb8310..0x5fb841b\tcall', '0x5fb838b\t0x61c3530\t0x5fb8310..0x5fb841b\tcall', '0x5fb83a9\t0x61c3530\t0x5fb8310..0x5fb841b\tcall', '0x5fb8463\t0x61c3530\t0x5fb8420..0x5fb852b\tcall', '0x5fb8481\t0x61c3530\t0x5fb8420..0x5fb852b\tcall', '0x5fb849b\t0x61c3530\t0x5fb8420..0x5fb852b\tcall', '0x5fb84b9\t0x61c3530\t0x5fb8420..0x5fb852b\tcall', '0x5fb8573\t0x61c3530\t0x5fb8530..0x5fb863c\tcall', '0x5fb858e\t0x61c3530\t0x5fb8530..0x5fb863c\tcall', '0x5fb85a8\t0x61c3530\t0x5fb8530..0x5fb863c\tcall', '0x5fb85c6\t0x61c3530\t0x5fb8530..0x5fb863c\tcall', '0x5fb8683\t0x61c3530\t0x5fb8640..0x5fb874c\tcall', '0x5fb869e\t0x61c3530\t0x5fb8640..0x5fb874c\tcall', '0x5fb86b8\t0x61c3530\t0x5fb8640..0x5fb874c\tcall', '0x5fb86d6\t0x61c3530\t0x5fb8640..0x5fb874c\tcall', '0x5fbc424\t0x61c3530\t0x5fbc1a0..0x5fbca44\tcall', '0x5fbc449\t0x61c3530\t0x5fbc1a0..0x5fbca44\tcall', '0x5fbc469\t0x61c3530\t0x5fbc1a0..0x5fbca44\tcall', '0x5fbc487\t0x61c3530\t0x5fbc1a0..0x5fbca44\tcall', '0x5fbef64\t0x61c3530\t0x5fbed30..0x5fbf077\tcall', '0x5fbef7f\t0x61c3530\t0x5fbed30..0x5fbf077\tcall', '0x5fbef99\t0x61c3530\t0x5fbed30..0x5fbf077\tcall', '0x5fbefb8\t0x61c3530\t0x5fbed30..0x5fbf077\tcall', '0x5fbf41d\t0x61c3530\t0x5fbf0b0..0x5fbf588\tcall', '0x5fbf444\t0x61c3530\t0x5fbf0b0..0x5fbf588\tcall', '0x5fbfdd1\t0x61c3530\t0x5fbfc20..0x5fbff39\tcall', '0x5fbfdec\t0x61c3530\t0x5fbfc20..0x5fbff39\tcall', '0x5fbfe06\t0x61c3530\t0x5fbfc20..0x5fbff39\tcall', '0x5fbfe25\t0x61c3530\t0x5fbfc20..0x5fbff39\tcall', '0x5fc01d3\t0x61c3530\t0x5fbff40..0x5fc02e8\tcall', '0x5fc01f2\t0x61c3530\t0x5fbff40..0x5fc02e8\tcall', '0x5fc0ac1\t0x61c3530\t0x5fc0910..0x5fc0c29\tcall', '0x5fc0adc\t0x61c3530\t0x5fc0910..0x5fc0c29\tcall', '0x5fc0af6\t0x61c3530\t0x5fc0910..0x5fc0c29\tcall', '0x5fc0b15\t0x61c3530\t0x5fc0910..0x5fc0c29\tcall', '0x5fc0ec3\t0x61c3530\t0x5fc0c30..0x5fc0fd8\tcall', '0x5fc0ee2\t0x61c3530\t0x5fc0c30..0x5fc0fd8\tcall', '0x5fc1808\t0x61c3530\t0x5fc1600..0x5fc1979\tcall', '0x5fc1827\t0x61c3530\t0x5fc1600..0x5fc1979\tcall', '0x5fc1841\t0x61c3530\t0x5fc1600..0x5fc1979\tcall', '0x5fc1860\t0x61c3530\t0x5fc1600..0x5fc1979\tcall', '0x5fc1d09\t0x61c3530\t0x5fc1980..0x5fc1e23\tcall', '0x5fc1d2b\t0x61c3530\t0x5fc1980..0x5fc1e23\tcall', '0x5fc2741\t0x61c3530\t0x5fc24f0..0x5fc27f7\tcall', '0x5fc2a20\t0x61c3530\t0x5fc2900..0x5fc3acf\tcall', '0x5fc2a5a\t0x61c3530\t0x5fc2900..0x5fc3acf\tcall', '0x5fc37a1\t0x61c3530\t0x5fc2900..0x5fc3acf\tcall', '0x5fc37db\t0x61c3530\t0x5fc2900..0x5fc3acf\tcall', '0x5fc385c\t0x61c3530\t0x5fc2900..0x5fc3acf\tcall', '0x5fc3888\t0x61c3530\t0x5fc2900..0x5fc3acf\tcall', '0x5fc3e6d\t0x61c3530\t0x5fc3b00..0x5fc3fd8\tcall', '0x5fc3e94\t0x61c3530\t0x5fc3b00..0x5fc3fd8\tcall', '0x5fc4b38\t0x61c3530\t0x5fc46c0..0x5fc4d78\tcall', '0x5fc6f61\t0x61c3530\t0x5fc6ec0..0x5fc70b6\tcall', '0x5fc6f97\t0x61c3530\t0x5fc6ec0..0x5fc70b6\tcall', '0x5fc7181\t0x61c3530\t0x5fc70e0..0x5fc72d6\tcall', '0x5fc71b7\t0x61c3530\t0x5fc70e0..0x5fc72d6\tcall', '0x5fc73a1\t0x61c3530\t0x5fc7300..0x5fc74f6\tcall', '0x5fc73d7\t0x61c3530\t0x5fc7300..0x5fc74f6\tcall', '0x5fc7c45\t0x61c3530\t0x5fc7b40..0x5fc806b\tcall', '0x5fc7c72\t0x61c3530\t0x5fc7b40..0x5fc806b\tcall', '0x5fc7ca7\t0x61c3530\t0x5fc7b40..0x5fc806b\tcall', '0x5fc7cc8\t0x61c3530\t0x5fc7b40..0x5fc806b\tcall', '0x5fc815d\t0x61c3530\t0x5fc80a0..0x5fc852b\tcall', '0x5fc8189\t0x61c3530\t0x5fc80a0..0x5fc852b\tcall', '0x5fc89de\t0x61c3530\t0x5fc8590..0x5fc8ece\tcall', '0x5fc8a06\t0x61c3530\t0x5fc8590..0x5fc8ece\tcall', '0x61c3d25\t0x61c3530\t0x61c3c00..0x61c3daf\tcall']

def callers_tsv_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CALLERS_TSV_EXACT else 'callers.tsv'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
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
        ["objdump", "-d", "--start-address=0x61c3530",
         "--stop-address=0x61c389d", BIN],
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
        [sys.executable, "tests/test_hash_callee_61c3530_115.py"],
        cwd=ROOT, capture_output=True, text=True,
    )
    if test.returncode != 0:
        fail("model tests failed:\n%s%s" % (test.stdout, test.stderr))
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
