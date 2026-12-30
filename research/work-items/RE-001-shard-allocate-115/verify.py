"""Packet checker for RE-001-shard-allocate-115.

Run from the repository root:
    python3 research/work-items/RE-001-shard-allocate-115/verify.py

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
    ("main-5f117a0.objdump.txt", "0x5f117a0", "0x5f11c38"),
]

SAMPLES = {
    # VA -> expected instruction bytes (objdump text, lowercased, no spaces)
    0x5F117A0: "f30f1efa",  # endbr64
    0x5F117AF: "4883ce07",  # or $0x7,%rsi: rounding to 8
    0x5F11834: "f0410fb00c24",  # lock cmpxchg %cl,(%r12): global lock
    0x5F11864: "e847bf1400",  # call AllocateAligned 0x605d7b0 (global path)
    0x5F11910: "4821d0",  # and %rdx,%rax: cpuid mask
    0x5F11A55: "e856bd1400",  # call AllocateAligned 0x605d7b0 (grow path)
    0x5F11B63: "e848bc1400",  # call AllocateAligned 0x605d7b0 (direct path)
    # self-check instructions (anti-low-quality gate)
    0x5F11869: "488b9330090000",  # mov 0x930(%rbx),%rdx: snapshot source
    0x5F11931: "e83ac81400",  # call shard refresh 0x605e170
    0x5F11B70: "e88b56ffff",  # call post-direct 0x5f07200
}


def fail(msg):
    print("FAIL:", msg)
    sys.exit(1)


EXPECTED_RELOCATIONS_TXT_EXACT = ['Relocation / PLT notes for the RE-001 shard allocation window (node #115).', '', 'Window 0x5f117a0:', '- One rip-relative GOT read in-window: cmpq $0 against GOT slot', '  0x64ed7e8 at 0x5f118c8 gates the TLS getter call below.', '- PLT calls: sched_yield 0x63f0b20 (spin-loop yield sites 0x5f11848,', '  0x5f11ad5, 0x5f11aed), TLS getter 0x63f13b0', '  (_ZTHN7rocksdb15ConcurrentArena9tls_cpuidE, site 0x5f118d2),', '  __throw_system_error 0x63f0f90 (code 0x23 at 0x5f11bf3, code 1 at', '  0x5f11c0d), __stack_chk_fail 0x63f0d70, _Unwind_Resume 0x63f0a50.', '- Internal calls: AllocateAligned 0x605d7b0 at three sites', '  (0x5f11864 global path, 0x5f11a55 grow path, 0x5f11b63 direct', '  path), shard refresh 0x605e170 (site 0x5f11931), post-direct', '  0x5f07200 (site 0x5f11b70), guard release 0x5f0b5e0 (cleanup', '  sites 0x5f11bb3 and 0x5f11bc4).', '- No .rodata string reference in-window; the window reads no other', '  GOT slot.', '', 'Vtable / RELATIVE notes:', '- The window is reached through the outer class vtable (see the', '  destructor-pair packet: vtable 0x64cc5d8 holds 0x5f10180,', '  0x5f10d00, 0x5f11c40, 0x5f117a0, 0x5f04da0). The slots themselves', '  are zero in the file and resolve only through their RELATIVE', "  entries; see census.py output and records.json for this window's", '  slot and any qword hit.']

def relocations_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_TXT_EXACT else 'relocations.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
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
    got = blocks.get("0x5f117a0")
    if got is None or any(got[k] != cen[k] for k in
                           ("direct_calls", "tail_jumps",
                            "qword_hits_file_offsets", "relative_slots")):
        fail("census mismatch for main: %r" % census)
    # Model tests pass
    tests = subprocess.run(
        [sys.executable, os.path.join(ROOT, "tests",
                                      "test_shard_allocate_115.py")],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    if "failed" in tests and "0 failed" not in tests:
        fail("model tests failed:\n%s" % tests)
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
