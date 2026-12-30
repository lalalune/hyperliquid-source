"""Packet checker for RE-001-value-resolve-store-115.

Run from the repository root:
    python3 research/work-items/RE-001-value-resolve-store-115/verify.py

Checks, all against the digest-verified work binary:
1. binary SHA-256 matches provenance/artifacts.json;
2. MANIFEST.sha256 entries match the packet files;
3. the FDE, body digest, window and caller excerpts reproduce;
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
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
BIN = "work/hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

SAMPLES = {
    # VA -> expected instruction bytes (objdump text, lowercased, no spaces)
    0x5F09E90: "f30f1efa",  # endbr64
    0x5F09EB2: "8b576c",  # mov 0x6c(%rdi),%edx: width gate
    0x5F09F3F: "e8ec952b00",  # call hash callee (first fold input)
    0x5F09F52: "4989c4",  # mov %rax,%r12: first fold result kept
    # (the movabs seed constants are wrapped across objdump lines,
    # so they are checked via the verbatim excerpt, not this regex)
    # self-check instructions (anti-low-quality gate)
    0x5F09EC3: "488b00",  # mov (%rax),%rax: direct load
    0x5F09F10: "884500",  # mov %al,0x0(%rbp): width-1 store
    0x5F09FA2: "4c31e0",  # xor %r12,%rax: final fold
}


def fail(msg):
    print("FAIL:", msg)
    sys.exit(1)


def check_body(window, start, end, body):
    if (window["start"] != hex(start) or window["end"] != hex(end)
            or window["size_bytes"] != end - start or len(body) != end - start):
        raise ValueError("window bounds or size differ from FDE")
    if hashlib.sha256(body).hexdigest() != window["target_body_sha256"]:
        raise ValueError("target body digest mismatch")


def check_fde(data, window):
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    from elf_index import sections
    from fde_extents import eh_frame_records

    secs = sections(data)
    frame, = (s for s in secs if s["name"] == ".eh_frame")
    text, = (s for s in secs if s["name"] == ".text" and s["flags"] & 4)
    _, records = eh_frame_records(data, secs)
    fde, = (r for r in records if r["start"] == 0x5F09E90)
    offset = fde["fde"] - frame["address"]
    length, = struct.unpack_from("<I", data, frame["offset"] + offset)
    if (window["fde_offset"] != hex(offset) or window["fde_length"] != hex(length)
            or int(window["cie_offset"], 0) != fde["cie"] - frame["address"]):
        raise ValueError("FDE or CIE metadata mismatch")
    start, end = fde["start"], fde["end"]
    if not text["address"] <= start < end <= text["address"] + text["size"]:
        raise ValueError("FDE outside .text")
    begin = text["offset"] + start - text["address"]
    check_body(window, start, end, data[begin:begin + end - start])


def main():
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
    check_fde(data, records["window"])
    # MANIFEST
    manifest = {}
    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in open(os.path.join(HERE, "MANIFEST.sha256"), encoding="utf-8").read().split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'caller-5f0ea4f.objdump.txt', 'census.py', 'export_excerpts.py', 'frames.txt', 'records.json', 'relocations.txt', 'verify.py', 'window-5f09e90.objdump.txt']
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
        ["objdump", "-d", "--start-address=0x5f09e90",
         "--stop-address=0x5f09faf", BIN],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    saved = open(os.path.join(HERE, "window-5f09e90.objdump.txt")).read()
    if out != saved:
        fail("excerpt does not regenerate")
    caller = subprocess.run(
        ["objdump", "-d", "--insn-width=16", "--start-address=0x5f0e955",
         "--stop-address=0x5f0ea54", BIN],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    if caller != open(os.path.join(HERE, "caller-5f0ea4f.objdump.txt")).read():
        fail("caller excerpt does not regenerate")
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
        [sys.executable, "tests/test_value_resolve_store_115.py"],
        cwd=ROOT, capture_output=True, text=True,
    )
    if test.returncode != 0:
        fail("model tests failed:\n%s%s" % (test.stdout, test.stderr))
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
