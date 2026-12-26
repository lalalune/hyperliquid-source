"""Checker for the RE-001-last-index-predicate-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-last-index-predicate-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run; predicate
instructions byte-for-byte against a fresh objdump run and the raw
binary; the FDE ranges against a fresh frame dump; census
consistency (callers.tsv counts, all four direct call sites,
byte-level spot checks of call sites); the semantic records; and the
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
    ("main.txt", 0x5F6AFA0, 0x5F6AFC8),
    ("site-5f6b0e9.txt", 0x5F6B0DE, 0x5F6B0F7),
    ("record-store.txt", 0x5F6B24A, 0x5F6B258),
    ("site-5f73880.txt", 0x5F73853, 0x5F738A8),
    ("site-5f92bce.txt", 0x5F92BBE, 0x5F92BDE),
    ("site-5f9a0e4.txt", 0x5F9A0D9, 0x5F9A0EF),
]

# (address, raw bytes) spot checks, taken from the excerpt byte
# columns and confirmed against the raw binary by this checker
# itself. Predicate entry, link load, flag-byte load, flag test,
# index test, flag-or, count load, count minus one, last-index
# compare, last-index set, and the four call sites.
SPOT_BYTES = {
    0x5F6AFA0: "f30f1efa",
    0x5F6AFA4: "488b4710",
    0x5F6AFA8: "0fb68054060000",
    0x5F6AFB3: "85f6",
    0x5F6AFB5: "0f9fc0",
    0x5F6AFB8: "08d0",
    0x5F6AFBC: "8b4754",
    0x5F6AFBF: "83e801",
    0x5F6AFC2: "39f0",
    0x5F6AFC4: "0f94c0",
    0x5F6B0E9: "e8b2feffff",
    0x5F73880: "e81b77ffff",
    0x5F92BCE: "e8cd83fdff",
    0x5F9A0E4: "e8b70efdff",
}

# (call site, expected target) byte-level spot checks: all four
# direct call sites of the predicate.
SPOT_CALLS = {
    0x5F6B0E9: 0x5F6AFA0,
    0x5F73880: 0x5F6AFA0,
    0x5F92BCE: 0x5F6AFA0,
    0x5F9A0E4: 0x5F6AFA0,
}

EXCERPT_OF = {
    0x5F6AFA0: "main.txt",
    0x5F6AFA4: "main.txt",
    0x5F6AFA8: "main.txt",
    0x5F6AFB3: "main.txt",
    0x5F6AFB5: "main.txt",
    0x5F6AFB8: "main.txt",
    0x5F6AFBC: "main.txt",
    0x5F6AFBF: "main.txt",
    0x5F6AFC2: "main.txt",
    0x5F6AFC4: "main.txt",
    0x5F6B0E9: "site-5f6b0e9.txt",
    0x5F73880: "site-5f73880.txt",
    0x5F92BCE: "site-5f92bce.txt",
    0x5F9A0E4: "site-5f9a0e4.txt",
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
                "site-5f6b0e9.txt", "record-store.txt",
                "site-5f73880.txt", "site-5f92bce.txt",
                "site-5f9a0e4.txt", "frames.txt", "relocations.txt",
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
        pattern = r"\s*%x:\s+((?:[0-9a-f]{2} )+)" % address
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
    for needle in ("pc=0000000005f6afa0..0000000005f6afc8",
                   "pc=0000000005f6b000..0000000005f6b516",
                   "pc=0000000005f733c0..0000000005f743d9",
                   "pc=0000000005f916f0..0000000005f9360c",
                   "pc=0000000005f999d0..0000000005f9a478"):
        if needle not in frames:
            fail("FDE range missing: %s" % needle)
        if needle not in (PACKET / "frames.txt").read_text():
            fail("frames.txt missing: %s" % needle)


def check_census():
    proc = subprocess.Popen(
        ["objdump", "-d", str(BINARY)],
        stdout=subprocess.PIPE, text=True)
    pattern = re.compile(
        r"\s*([0-9a-f]+):\s+[0-9a-f ]+\t(call|jmp)\s+(5f6afa0)\b")
    found = {0x5F6AFA0: {"call": set(), "jmp": set()}}
    for line in proc.stdout:
        match = pattern.match(line)
        if match:
            found[int(match.group(3), 16)][match.group(2)].add(
                int(match.group(1), 16))
    proc.wait()
    if proc.returncode != 0:
        fail("objdump census failed")
    if found[0x5F6AFA0]["call"] != {0x5F6B0E9, 0x5F73880, 0x5F92BCE,
                                    0x5F9A0E4}:
        fail("predicate call sites mismatch: %s"
             % found[0x5F6AFA0]["call"])
    if found[0x5F6AFA0]["jmp"]:
        fail("unexpected tail jumps")
    callers = (PACKET / "callers.tsv").read_text().splitlines()
    if callers != ["window\tsite\tkind",
                   "predicate\t0x5f6b0e9\tcall",
                   "predicate\t0x5f73880\tcall",
                   "predicate\t0x5f92bce\tcall",
                   "predicate\t0x5f9a0e4\tcall"]:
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
    if records["census"]["predicate_0x5f6afa0"]["direct_calls"] != [
            "0x5f6b0e9", "0x5f73880", "0x5f92bce", "0x5f9a0e4"]:
        fail("records predicate census mismatch")
    if "endbr64" in json.dumps(records):
        fail("records carry instruction-level detail")


def check_model_tests():
    result = subprocess.run(
        [sys.executable, str(ROOT / "tests" / "test_last_index_predicate_115.py")],
        capture_output=True, text=True, cwd=ROOT)
    if result.returncode != 0:
        fail("model tests failed:\n%s\n%s" % (result.stdout, result.stderr))


EXPECTED_FRAMES_EXACT = ['# 0035dd14 0000000000000010 0035dd18 pc=0000000005f6afa0..0000000005f6afc8', '0035dd14 0000000000000010 0035dd18 FDE cie=00000000 pc=0000000005f6afa0..0000000005f6afc8', '  DW_CFA_nop', '  DW_CFA_nop', '  DW_CFA_nop', '', '# 00748d10 00000000000000b4 00018ae4 pc=0000000005f6b000..0000000005f6b516', '00748d10 00000000000000b4 00018ae4 FDE cie=00730230 pc=0000000005f6b000..0000000005f6b516', '  Augmentation data:     83 72 02 ff', '  DW_CFA_advance_loc: 6 to 0000000005f6b006', '  DW_CFA_def_cfa_offset: 16', '  DW_CFA_offset: r15 (r15) at cfa-16', '  DW_CFA_advance_loc: 2 to 0000000005f6b008', '  DW_CFA_def_cfa_offset: 24', '  DW_CFA_offset: r14 (r14) at cfa-24', '  DW_CFA_advance_loc: 2 to 0000000005f6b00a', '  DW_CFA_def_cfa_offset: 32', '  DW_CFA_offset: r13 (r13) at cfa-32', '  DW_CFA_advance_loc: 2 to 0000000005f6b00c', '  DW_CFA_def_cfa_offset: 40', '  DW_CFA_offset: r12 (r12) at cfa-40', '  DW_CFA_advance_loc: 1 to 0000000005f6b00d', '  DW_CFA_def_cfa_offset: 48', '  DW_CFA_offset: r6 (rbp) at cfa-48', '  DW_CFA_advance_loc: 1 to 0000000005f6b00e', '  DW_CFA_def_cfa_offset: 56', '  DW_CFA_offset: r3 (rbx) at cfa-56', '  DW_CFA_advance_loc: 4 to 0000000005f6b012', '  DW_CFA_def_cfa_offset: 144', '  DW_CFA_advance_loc2: 761 to 0000000005f6b30b', '  DW_CFA_remember_state', '  DW_CFA_def_cfa_offset: 56', '  DW_CFA_advance_loc: 7 to 0000000005f6b312', '  DW_CFA_def_cfa_offset: 48', '  DW_CFA_advance_loc: 1 to 0000000005f6b313', '  DW_CFA_def_cfa_offset: 40', '  DW_CFA_advance_loc: 2 to 0000000005f6b315', '  DW_CFA_def_cfa_offset: 32', '  DW_CFA_advance_loc: 2 to 0000000005f6b317', '  DW_CFA_def_cfa_offset: 24', '  DW_CFA_advance_loc: 2 to 0000000005f6b319', '  DW_CFA_def_cfa_offset: 16', '  DW_CFA_advance_loc: 2 to 0000000005f6b31b', '  DW_CFA_def_cfa_offset: 8', '  DW_CFA_advance_loc: 5 to 0000000005f6b320', '  DW_CFA_restore_state', '  DW_CFA_advance_loc1: 110 to 0000000005f6b38e', '  DW_CFA_def_cfa_offset: 152', '  DW_CFA_advance_loc: 6 to 0000000005f6b394', '  DW_CFA_def_cfa_offset: 160', '  DW_CFA_advance_loc: 2 to 0000000005f6b396', '  DW_CFA_def_cfa_offset: 168', '  DW_CFA_advance_loc: 2 to 0000000005f6b398', '  DW_CFA_def_cfa_offset: 176', '  DW_CFA_advance_loc: 7 to 0000000005f6b39f', '  DW_CFA_def_cfa_offset: 184', '  DW_CFA_advance_loc: 2 to 0000000005f6b3a1', '  DW_CFA_def_cfa_offset: 192', '  DW_CFA_advance_loc: 2 to 0000000005f6b3a3', '  DW_CFA_def_cfa_offset: 200', '  DW_CFA_advance_loc: 2 to 0000000005f6b3a5', '  DW_CFA_def_cfa_offset: 208', '  DW_CFA_advance_loc: 2 to 0000000005f6b3a7', '  DW_CFA_def_cfa_offset: 216', '  DW_CFA_advance_loc: 13 to 0000000005f6b3b4', '  DW_CFA_def_cfa_offset: 224', '  DW_CFA_advance_loc: 2 to 0000000005f6b3b6', '  DW_CFA_def_cfa_offset: 232', '  DW_CFA_advance_loc: 4 to 0000000005f6b3ba', '  DW_CFA_def_cfa_offset: 240', '  DW_CFA_advance_loc: 14 to 0000000005f6b3c8', '  DW_CFA_def_cfa_offset: 144', '  DW_CFA_advance_loc1: 136 to 0000000005f6b450', '  DW_CFA_remember_state', '  DW_CFA_def_cfa_offset: 56', '  DW_CFA_advance_loc: 1 to 0000000005f6b451', '  DW_CFA_def_cfa_offset: 48', '  DW_CFA_advance_loc: 1 to 0000000005f6b452', '  DW_CFA_def_cfa_offset: 40', '  DW_CFA_advance_loc: 2 to 0000000005f6b454', '  DW_CFA_def_cfa_offset: 32', '  DW_CFA_advance_loc: 2 to 0000000005f6b456', '  DW_CFA_def_cfa_offset: 24', '  DW_CFA_advance_loc: 2 to 0000000005f6b458', '  DW_CFA_def_cfa_offset: 16', '  DW_CFA_advance_loc: 2 to 0000000005f6b45a', '  DW_CFA_def_cfa_offset: 8', '  DW_CFA_advance_loc: 6 to 0000000005f6b460', '  DW_CFA_restore_state', '  DW_CFA_advance_loc1: 108 to 0000000005f6b4cc', '  DW_CFA_remember_state', '  DW_CFA_def_cfa_offset: 56', '  DW_CFA_advance_loc: 13 to 0000000005f6b4d9', '  DW_CFA_def_cfa_offset: 48', '  DW_CFA_advance_loc: 4 to 0000000005f6b4dd', '  DW_CFA_def_cfa_offset: 40', '  DW_CFA_advance_loc: 2 to 0000000005f6b4df', '  DW_CFA_def_cfa_offset: 32', '  DW_CFA_advance_loc: 2 to 0000000005f6b4e1', '  DW_CFA_def_cfa_offset: 24', '  DW_CFA_advance_loc: 2 to 0000000005f6b4e3', '  DW_CFA_def_cfa_offset: 16', '  DW_CFA_advance_loc: 2 to 0000000005f6b4e5', '  DW_CFA_def_cfa_offset: 8', '  DW_CFA_advance_loc: 11 to 0000000005f6b4f0', '  DW_CFA_restore_state', '', '# 0074930c 0000000000000054 000190e0 pc=0000000005f733c0..0000000005f743d9', '0074930c 0000000000000054 000190e0 FDE cie=00730230 pc=0000000005f733c0..0000000005f743d9', '  Augmentation data:     b9 6f 02 ff', '  DW_CFA_advance_loc: 5 to 0000000005f733c5', '  DW_CFA_def_cfa_offset: 16', '  DW_CFA_offset: r6 (rbp) at cfa-16', '  DW_CFA_advance_loc: 3 to 0000000005f733c8', '  DW_CFA_def_cfa_register: r6 (rbp)', '  DW_CFA_advance_loc: 8 to 0000000005f733d0', '  DW_CFA_offset: r15 (r15) at cfa-24', '  DW_CFA_offset: r14 (r14) at cfa-32', '  DW_CFA_offset: r13 (r13) at cfa-40', '  DW_CFA_offset: r12 (r12) at cfa-48', '  DW_CFA_advance_loc: 4 to 0000000005f733d4', '  DW_CFA_offset: r3 (rbx) at cfa-56', '  DW_CFA_advance_loc2: 730 to 0000000005f736ae', '  DW_CFA_GNU_args_size: 128', '  DW_CFA_advance_loc1: 188 to 0000000005f7376a', '  DW_CFA_GNU_args_size: 0', '  DW_CFA_advance_loc2: 382 to 0000000005f738e8', '  DW_CFA_GNU_args_size: 48', '  DW_CFA_advance_loc: 56 to 0000000005f73920', '  DW_CFA_GNU_args_size: 0', '  DW_CFA_advance_loc2: 598 to 0000000005f73b76', '  DW_CFA_remember_state', '  DW_CFA_def_cfa: r7 (rsp) ofs 8', '  DW_CFA_advance_loc: 10 to 0000000005f73b80', '  DW_CFA_restore_state', '  DW_CFA_advance_loc2: 984 to 0000000005f73f58', '  DW_CFA_GNU_args_size: 16', '  DW_CFA_advance_loc1: 103 to 0000000005f73fbf', '  DW_CFA_GNU_args_size: 0', '  DW_CFA_advance_loc2: 376 to 0000000005f74137', '  DW_CFA_GNU_args_size: 48', '  DW_CFA_advance_loc1: 126 to 0000000005f741b5', '  DW_CFA_GNU_args_size: 0', '  DW_CFA_nop', '  DW_CFA_nop', '', '# 0074a5ec 0000000000000060 0001a3c0 pc=0000000005f916f0..0000000005f9360c', '0074a5ec 0000000000000060 0001a3c0 FDE cie=00730230 pc=0000000005f916f0..0000000005f9360c', '  Augmentation data:     97 67 02 ff', '  DW_CFA_advance_loc: 5 to 0000000005f916f5', '  DW_CFA_def_cfa_offset: 16', '  DW_CFA_offset: r6 (rbp) at cfa-16', '  DW_CFA_advance_loc: 3 to 0000000005f916f8', '  DW_CFA_def_cfa_register: r6 (rbp)', '  DW_CFA_advance_loc: 40 to 0000000005f91720', '  DW_CFA_offset: r15 (r15) at cfa-24', '  DW_CFA_offset: r14 (r14) at cfa-32', '  DW_CFA_offset: r13 (r13) at cfa-40', '  DW_CFA_offset: r12 (r12) at cfa-48', '  DW_CFA_offset: r3 (rbx) at cfa-56', '  DW_CFA_advance_loc2: 836 to 0000000005f91a64', '  DW_CFA_GNU_args_size: 128', '  DW_CFA_advance_loc2: 1728 to 0000000005f92124', '  DW_CFA_GNU_args_size: 0', '  DW_CFA_advance_loc2: 496 to 0000000005f92314', '  DW_CFA_GNU_args_size: 128', '  DW_CFA_advance_loc: 43 to 0000000005f9233f', '  DW_CFA_GNU_args_size: 0', '  DW_CFA_advance_loc2: 266 to 0000000005f92449', '  DW_CFA_GNU_args_size: 128', '  DW_CFA_advance_loc: 33 to 0000000005f9246a', '  DW_CFA_GNU_args_size: 0', '  DW_CFA_advance_loc2: 857 to 0000000005f927c3', '  DW_CFA_GNU_args_size: 48', '  DW_CFA_advance_loc2: 462 to 0000000005f92991', '  DW_CFA_GNU_args_size: 0', '  DW_CFA_advance_loc2: 443 to 0000000005f92b4c', '  DW_CFA_remember_state', '  DW_CFA_def_cfa: r7 (rsp) ofs 8', '  DW_CFA_advance_loc: 4 to 0000000005f92b50', '  DW_CFA_restore_state', '  DW_CFA_advance_loc1: 235 to 0000000005f92c3b', '  DW_CFA_GNU_args_size: 96', '  DW_CFA_advance_loc2: 386 to 0000000005f92dbd', '  DW_CFA_GNU_args_size: 0', '  DW_CFA_nop', '  DW_CFA_nop', '  DW_CFA_nop', '', '# 0074a920 0000000000000038 0001a6f4 pc=0000000005f999d0..0000000005f9a478', '0074a920 0000000000000038 0001a6f4 FDE cie=00730230 pc=0000000005f999d0..0000000005f9a478', '  Augmentation data:     0b 68 02 ff', '  DW_CFA_advance_loc: 5 to 0000000005f999d5', '  DW_CFA_def_cfa_offset: 16', '  DW_CFA_offset: r6 (rbp) at cfa-16', '  DW_CFA_advance_loc: 3 to 0000000005f999d8', '  DW_CFA_def_cfa_register: r6 (rbp)', '  DW_CFA_advance_loc: 2 to 0000000005f999da', '  DW_CFA_offset: r15 (r15) at cfa-24', '  DW_CFA_advance_loc: 7 to 0000000005f999e1', '  DW_CFA_offset: r14 (r14) at cfa-32', '  DW_CFA_offset: r13 (r13) at cfa-40', '  DW_CFA_advance_loc: 6 to 0000000005f999e7', '  DW_CFA_offset: r12 (r12) at cfa-48', '  DW_CFA_offset: r3 (rbx) at cfa-56', '  DW_CFA_advance_loc2: 748 to 0000000005f99cd3', '  DW_CFA_GNU_args_size: 96', '  DW_CFA_advance_loc: 46 to 0000000005f99d01', '  DW_CFA_GNU_args_size: 0', '  DW_CFA_advance_loc2: 793 to 0000000005f9a01a', '  DW_CFA_remember_state', '  DW_CFA_def_cfa: r7 (rsp) ofs 8', '  DW_CFA_advance_loc: 6 to 0000000005f9a020', '  DW_CFA_restore_state', '  DW_CFA_nop']

def frames_exact_mismatch(value):
    return None if list(value) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'artifact': 'work/hl-node-115.bin', 'artifact_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'call_sites': [{'arguments': ['rdi=obj (r13)', 'rsi=index (r15d)', 'rdx=0 (dl zeroed at 0x5f6b0de)'], 'caller_function': '0x5f6b000..0x5f6b516', 'result_disposition': "stored to stack slot rsp+0x10, then copied to the constructed record's +0x92 byte (record-store excerpt)", 'site': '0x5f6b0e9'}, {'arguments': ['rdi=obj (rbx)', 'rsi=index (r13d, stack dword -0x3a4)', 'rdx=flag byte (movzbl stack byte -0x38f)'], 'caller_function': '0x5f733c0..0x5f743d9', 'result_disposition': 'zero-extended and pushed as a stack argument to the 0x5f40070 call at 0x5f738e8', 'site': '0x5f73880'}, {'arguments': ['rdi=obj (r15)', 'rsi=index (stack dword -0x2364)', 'rdx=flag byte (movzbl stack byte -0x208f)'], 'caller_function': '0x5f916f0..0x5f9360c', 'result_disposition': 'zero-extended into r8d, the fifth argument register of the 0x5f8bf00 call at 0x5f92c3b', 'site': '0x5f92bce'}, {'arguments': ['rdi=obj (r13)', 'rsi=index (r14d)', 'rdx=0 (dl zeroed at 0x5f9a0d9)'], 'caller_function': '0x5f999d0..0x5f9a478', 'result_disposition': 'stored to stack byte -0xc71(%rbp); later use inside the caller not claimed', 'site': '0x5f9a0e4'}], 'census': {'predicate_0x5f6afa0': {'direct_calls': ['0x5f6b0e9', '0x5f73880', '0x5f92bce', '0x5f9a0e4'], 'relative_addends': 0, 'stored_qwords': [], 'tail_jumps': []}}, 'node': 115, 'not_claimed': ['caller function semantics beyond the site arguments and result dispositions', 'any meaning for the flag byte, the link byte at +0x654, or the count field beyond the rule stated', "the constructed record's other fields or the callees receiving the predicate result", "the virtual call preceding the 0x5f6b0e9 site or the 0x5f6b000 function's other behavior"], 'predicate': {'count_field': 'obj+0x54, signed 32-bit; count minus one computed with 32-bit wrap', 'flag': 'low byte of rdx only; upper bits of rdx ignored', 'index_test': 'signed greater-than-zero (index > 0)', 'link_byte': 'byte at [obj+0x10]+0x654; zero returns 0 at once', 'result': '1 exactly when the link byte is nonzero, and (index > 0 or the flag byte is nonzero), and (count - 1) equals index as 32-bit patterns; 0 otherwise', 'signature_registers': ['rdi=obj', 'rsi=index (signed 32-bit)', 'rdx=flag (low byte only)']}, 'provenance_path': 'artifacts/node/115/hl-node', 'task': 'RE-001', 'windows': [{'end': '0x5f6afc8', 'fde_range': '0x5f6afa0..0x5f6afc8', 'length_bytes': 40, 'name': 'last_index_predicate', 'role': 'whole function, modelled end to end', 'start': '0x5f6afa0'}]}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ['Relocation scan for RE-001-last-index-predicate-115.', '', 'Method (reproduced by census.py in this packet):', '  * Whole-file scan for an 8-byte little-endian qword equal to', '    the predicate address (0x5f6afa0).', '  * `readelf -r` output filtered for RELATIVE records mentioning', '    the predicate address.', '', 'Stored qwords: none for the predicate address.', 'RELATIVE records mentioning the predicate address:', '(none)']

def relocations_exact_mismatch(value):
    return None if list(value) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if frames_exact_mismatch((_packet / 'frames.txt').read_text().splitlines()):
        raise SystemExit('frames.txt exact mismatch')
    if records_exact_mismatch(__import__('json').loads((_packet / 'records.json').read_text())):
        raise SystemExit('records.json exact mismatch')
    if relocations_exact_mismatch((_packet / 'relocations.txt').read_text().splitlines()):
        raise SystemExit('relocations.txt exact mismatch')

def main():
    _exact_packet_check()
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
