"""Checker for the RE-001-stats-produce-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-stats-produce-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; excerpt
regeneration byte-for-byte against a fresh objdump run (the 13
new windows) and byte-identical re-ship against the source
packets (the 4 re-shipped excerpts); every excerpt instruction
byte-for-byte against the raw binary (a fresh objdump run with
raw bytes shown, parsed and compared to the file bytes at each
instruction address); spot instructions byte-for-byte against
a fresh objdump run and the raw binary (the entry byte of each
of the 13 new windows, plus three gate spots picked with
random.seed(20261106) from the direct call sites in main.txt:
0x607086b, 0x6070895, 0x60708cb); the FDE ranges in frames.txt
against a fresh frame dump; the relocation set against a fresh
relocation dump (the StatisticsImpl vtable + typeinfo records,
the HistogramImpl vtable + typeinfo records, the GOT slot and
the ruled-out lookalike slot); the string literals and the
pinned double constants against the raw binary; census
consistency (a fresh census scan for the key routines against
callers.tsv); the semantic records (re-deriving both vtable
slot tables, the typeinfo names, the GOT value and the
percentile constants from the binary); and the model tests in
tests/test_stats_produce_115.py.
Prints ALL CHECKS PASSED on success, else raises.
"""

import hashlib
import json
import random
import re
import struct
import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
BINARY = ROOT / "work" / "hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOWS = [
    ("main.txt", 0x6070810, 0x6070AB5),
    ("ticker_getter.txt", 0x6070430, 0x607047D),
    ("histogram_builder.txt", 0x6070500, 0x60705D8),
    ("histogram_init_a.txt", 0x606B080, 0x606B0A2),
    ("histogram_init_b.txt", 0x606B0C0, 0x606B10A),
    ("histogram_merge.txt", 0x606BDF0, 0x606BE3D),
    ("histogram_percentiles.txt", 0x606BCE0, 0x606BDCD),
    ("histogram_thunk.txt", 0x606BDD0, 0x606BDDD),
    ("histogram_delete.txt", 0x5D8B3B0, 0x5D8B3BE),
    ("shared_ptr_copy.txt", 0x5D35C00, 0x5D35C26),
    ("rebuild_caller.txt", 0x5D58720, 0x5D58809),
    ("stats_copy_site.txt", 0x5D58249, 0x5D5828C),
    ("log_dispatch.txt", 0x5FCF060, 0x5FCF153),
]

RESHIPPED = [
    ("stats_emit.txt", "research/work-items/RE-001-stats-emit-52020-115/main.txt"),
    ("mutex_lock.txt", "research/work-items/RE-001-mutex-wrappers-115/lock.txt"),
    ("mutex_unlock.txt", "research/work-items/RE-001-mutex-wrappers-115/unlock.txt"),
    ("acquire.txt", "research/work-items/RE-001-instrumented-acquire-6ca40-115/main.txt"),
]

# (r_offset, expected addend) for the relocation set.
EXPECTED_RELOCATIONS = {}
for _i in range(32):
    EXPECTED_RELOCATIONS[0x64D2D80 + _i * 8] = None  # filled below
STATS_VTABLE = [
    0x64D2CF8,  # typeinfo ptr at 0x64d2d80
    0x6070EA0, 0x6071040, 0x609D760, 0x609DC40, 0x5D32560, 0x6095E70,
    0x6096790, 0x5D2E090, 0x60956F0, 0x609D0E0, 0x60986B0, 0x6095710,
    0x609DE80, 0x609D980, 0x606FA20, 0x5D32A30, 0x5D2E770, 0x606FA30,
    0x5D2CA10, 0x6070490, 0x6070610, 0x6070700, 0x606FBA0, 0x6070DC0,
    0x6070C50, 0x5D48960, 0x606FFD0, 0x606FEF0, 0x6070B30, 0x6070810,
    0x6076030, 0x606FA40,
]
HIST_VTABLE = [
    0x64D2B58,  # typeinfo ptr at 0x64d2b78
    0x5D89570, 0x5D8B3B0, 0x606B0C0, 0x606B120, 0x606B1C0, 0x606BE40,
    0x606BC90, 0x606AF40, 0x606AF50, 0x606AF60, 0x5EEB2E0, 0x606B520,
    0x606B530, 0x606B5C0, 0x606B6B0, 0x606BDD0,
]
EXPECTED_RELOCATIONS.update({
    0x64D2D00: 0x975500,  # StatisticsImpl typeinfo name pointer
    0x64D2D08: 0x64D2CE0,  # StatisticsImpl typeinfo base pointer
    0x64D2CE8: 0x9754E0,  # Statistics typeinfo name pointer
    0x64D2B60: 0x9753F0,  # HistogramImpl typeinfo name pointer
    0x64ED2F0: 0x5D8B3B0,  # GOT slot read by the delete check
    0x64EAB50: 0x5D356E0,  # ruled-out lookalike data slot
})
for _i, _v in enumerate(STATS_VTABLE):
    EXPECTED_RELOCATIONS[0x64D2D80 + _i * 8] = _v
for _i, _v in enumerate(HIST_VTABLE):
    EXPECTED_RELOCATIONS[0x64D2B78 + _i * 8] = _v

LITERALS = {
    0x44FD60: b"%s COUNT : %lu\n",
    0x9609A0: b"%s P50 : %f P95 : %f P99 : %f P100 : %f COUNT : %lu SUM : %lu\n",
    0x4350A5: b"[%s:774] STATISTICS:\n %s",
    0x4451B9: b"db/db_impl/db_impl.cc",
}
DOUBLES = {0x459640: 95.0, 0x459258: 99.0}

GATE_SPOTS = [0x607086B, 0x6070895, 0x60708CB]


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def objdump(start, stop, raw=False):
    cmd = ["objdump", "-d"]
    if raw:
        cmd.append("--show-raw-insn")
    cmd += ["--start-address=%#x" % start, "--stop-address=%#x" % stop,
            "work/hl-node-115.bin"]
    return subprocess.run(cmd, capture_output=True, text=True,
                          check=True, cwd=ROOT).stdout


def vaddr_to_offset(vaddr):
    """File offset for a virtual address in .text/.rodata (both
    map 1:1 in the file layout used by this binary's segments
    for the ranges this checker reads)."""
    data = BINARY.read_bytes()
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        (p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz,
         _p_memsz, _p_align) = struct.unpack_from("<IIQQQQQQ", data, off)
        if p_type == 1 and p_vaddr <= vaddr < p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    raise SystemExit("no LOAD segment for %#x" % vaddr)


def check_digest():
    got = sha256_file(BINARY)
    assert got == DIGEST, "binary digest %s != %s" % (got, DIGEST)
    print("digest OK")


def check_manifest():
    lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
    seen = set()
    for line in lines:
        digest, name = line.split(None, 1)
        name = name.strip()
        assert name != "MANIFEST.sha256", "manifest lists itself"
        seen.add(name)
        assert sha256_file(PACKET / name) == digest, "manifest mismatch: %s" % name
    on_disk = {p.name for p in PACKET.iterdir()
               if p.is_file() and p.name != "MANIFEST.sha256"}
    assert seen == on_disk, "manifest/file set differs: %s vs %s" % (seen, on_disk)
    print("manifest OK (%d files)" % len(seen))


def check_excerpts():
    for name, start, stop in WINDOWS:
        fresh = objdump(start, stop)
        stored = (PACKET / name).read_text()
        assert fresh == stored, "excerpt regeneration differs: %s" % name
    print("excerpts regenerate OK (%d windows)" % len(WINDOWS))
    for name, source in RESHIPPED:
        stored = (PACKET / name).read_text()
        assert (ROOT / source).read_text() == stored, \
            "re-ship differs: %s" % name
    print("re-shipped excerpts OK (%d files)" % len(RESHIPPED))


def check_raw_bytes():
    data = BINARY.read_bytes()
    for name, start, stop in WINDOWS:
        text = objdump(start, stop, raw=True)
        n = 0
        for line in text.splitlines():
            m = re.match(r"\s*([0-9a-f]+):\t([0-9a-f ]+)\t", line)
            if not m:
                continue
            addr = int(m.group(1), 16)
            raw = bytes.fromhex(m.group(2).replace(" ", ""))
            off = vaddr_to_offset(addr)
            assert data[off:off + len(raw)] == raw, \
                "raw bytes differ at %#x in %s" % (addr, name)
            n += 1
        assert n > 0, "no instructions parsed in %s" % name
    print("raw bytes OK (%d windows)" % len(WINDOWS))


def check_spots():
    data = BINARY.read_bytes()
    spots = [start for _name, start, _stop in WINDOWS] + GATE_SPOTS
    for addr in spots:
        text = objdump(addr, addr + 16, raw=True)
        m = re.search(r"\s*([0-9a-f]+):\t([0-9a-f ]+)\t(\S.*)", text)
        assert m, "no instruction at %#x" % addr
        assert int(m.group(1), 16) == addr, "spot address mismatch %#x" % addr
        raw = bytes.fromhex(m.group(2).replace(" ", ""))
        off = vaddr_to_offset(addr)
        assert data[off:off + len(raw)] == raw, "spot bytes differ at %#x" % addr
    print("spot instructions OK (%d spots)" % len(spots))


def check_frames():
    text = subprocess.run(
        ["readelf", "--debug-dump=frames-interp", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    for line in (PACKET / "frames.txt").read_text().splitlines():
        assert line in text, "FDE line missing from fresh dump: %s" % line
    print("frames OK")


def check_relocations():
    text = subprocess.run(["readelf", "-r", str(BINARY)],
                          capture_output=True, text=True, check=True).stdout
    relocs = {}
    for line in text.splitlines():
        m = re.match("[ ]*([0-9a-f]+)[ ]+([0-9a-f]+)[ ]+R_X86_64_([A-Za-z]+)"
                     "(?:[ ]+([0-9a-f]+))?", line)
        if m and m.group(3) == "RELATIVE" and m.group(4) is not None:
            relocs[int(m.group(1), 16)] = int(m.group(4), 16)
    for off, want in EXPECTED_RELOCATIONS.items():
        assert relocs.get(off) == want, \
            "relocation %#x: got %#x want %#x" % (
                off, relocs.get(off, -1), want)
    print("relocations OK (%d records)" % len(EXPECTED_RELOCATIONS))


def check_literals():
    data = BINARY.read_bytes()
    for addr, want in LITERALS.items():
        off = vaddr_to_offset(addr)
        got = data[off:off + len(want)]
        assert got == want, "literal at %#x: %r" % (addr, got)
    for addr, want in DOUBLES.items():
        off = vaddr_to_offset(addr)
        got = struct.unpack_from("<d", data, off)[0]
        assert got == want, "double at %#x: %r" % (addr, got)
    print("literals OK")


def check_census():
    proc = subprocess.run(
        [sys.executable,
         "research/work-items/RE-001-stats-produce-115/census.py"],
        capture_output=True, text=True, check=True, cwd=ROOT)
    out = proc.stdout
    want = [
        "0x6070810 calls=0  jumps=0  leas=0  qwords=1 0x11ce60 relative=1 0x64d2e70",
        "0x5d52020 calls=1 0x5d7e339 jumps=0  leas=0  qwords=0  relative=0 ",
        "0x5d57770 calls=2 0x5d5879d 0x5d753d4 jumps=0  leas=0  qwords=0  relative=0 ",
        "0x606bdd0 calls=0  jumps=0  leas=0  qwords=1 0x11c830 relative=1 0x64d2bf8",
        "0x5d8b3b0 calls=0  jumps=0  leas=0  qwords=2 0x11c6e0 0x15cf88 relative=2 0x64d2b88 0x64ed2f0",
    ]
    for line in want:
        assert line in out, "census line missing: %s" % line
    rows = (PACKET / "callers.tsv").read_text().splitlines()
    assert rows[0] == "site\ttarget\tcaller\tkind"
    assert len(rows) == 1760, "callers.tsv rows: %d" % len(rows)
    print("census OK")


def check_records():
    rec = json.loads((PACKET / "records.json").read_text())
    assert rec["target_sha256"] == DIGEST
    assert rec["statistics_impl_vtable"]["slots"]["0xe8"] == "0x6070810"
    assert rec["histogram_impl_vtable"]["slots"]["0x78"] == "0x606bdd0"
    assert rec["histogram_impl_vtable"]["slots"]["0x08"] == "0x5d8b3b0"
    # Re-derive both vtable tables from .rela.dyn.
    data = BINARY.read_bytes()
    rela_off, rela_size = 0x6BE8, 0x163CC8
    off_map = {}
    for i in range(rela_size // 24):
        off, info, addend = struct.unpack_from("<QQq", data, rela_off + i * 24)
        if info & 0xFFFFFFFF == 8:
            off_map[off] = addend
    for idx in range(32):
        got = off_map[0x64D2D88 + idx * 8]
        want = int(rec["statistics_impl_vtable"]["slots"]["0x%02x" % (idx * 8)], 16)
        assert got == want, "stats vtable slot 0x%02x: %#x" % (idx * 8, got)
    for idx in range(16):
        got = off_map[0x64D2B80 + idx * 8]
        want = int(rec["histogram_impl_vtable"]["slots"]["0x%02x" % (idx * 8)], 16)
        assert got == want, "hist vtable slot 0x%02x: %#x" % (idx * 8, got)
    # Typeinfo names.
    for addr, want in [(0x975500, b"N7rocksdb14StatisticsImplE"),
                       (0x9754E0, b"N7rocksdb10StatisticsE"),
                       (0x9753F0, b"N7rocksdb13HistogramImplE")]:
        off = vaddr_to_offset(addr)
        end = data.index(b"\0", off)
        assert data[off:end] == want, "typeinfo name at %#x" % addr
    # Percentile constants in the percentiles excerpt (objdump
    # prints the RIP-relative targets as "# 459640" / "# 459258").
    pct = (PACKET / "histogram_percentiles.txt").read_text()
    assert "# 459640" in pct and "# 459258" in pct
    print("records OK")


def check_tests():
    proc = subprocess.run(
        [sys.executable, "tests/test_stats_produce_115.py"],
        capture_output=True, text=True, check=True, cwd=ROOT)
    assert "0 failed" in proc.stdout, proc.stdout
    print("model tests OK: %s" % proc.stdout.strip())


EXPECTED_FRAMES_EXACT = ['00346df0 0000000000000010 00346df4 FDE cie=00000000 pc=0000000005d35c00..0000000005d35c26', '0034b90c 0000000000000010 0034b910 FDE cie=00000000 pc=0000000005d8b3b0..0000000005d8b3be', '00362374 0000000000000030 00362378 FDE cie=00000000 pc=0000000005fcf060..0000000005fcf153', '00368eb8 0000000000000010 00368ebc FDE cie=00000000 pc=000000000606b020..000000000606b07c', '00368ecc 0000000000000010 00368ed0 FDE cie=00000000 pc=000000000606b080..000000000606b0a2', '00368f48 0000000000000010 00368f4c FDE cie=00000000 pc=000000000606b1d0..000000000606b253', '00368f5c 0000000000000010 00368f60 FDE cie=00000000 pc=000000000606b260..000000000606b4fe', '00368f70 0000000000000010 00368f74 FDE cie=00000000 pc=000000000606b500..000000000606b511', '00368fac 0000000000000010 00368fb0 FDE cie=00000000 pc=000000000606b540..000000000606b5b9', '00368fd4 0000000000000010 00368fd8 FDE cie=00000000 pc=000000000606b5d0..000000000606b6ae', '00369020 0000000000000034 00369024 FDE cie=00000000 pc=000000000606bce0..000000000606bdcd', '00369058 0000000000000010 0036905c FDE cie=00000000 pc=000000000606bdd0..000000000606bddd', '0036994c 0000000000000010 00369950 FDE cie=00000000 pc=0000000006070430..000000000607047d', '00732bdc 000000000000002c 000029b0 FDE cie=00730230 pc=0000000005d52020..0000000005d520c1', '00733078 000000000000004c 00002e4c FDE cie=00730230 pc=0000000005d57770..0000000005d586e3', '007330c8 0000000000000044 00002e9c FDE cie=00730230 pc=0000000005d58720..0000000005d58809', '0075b284 000000000000002c 0002b058 FDE cie=00730230 pc=000000000606b0c0..000000000606b10a', '0075b36c 000000000000002c 0002b140 FDE cie=00730230 pc=000000000606bdf0..000000000606be3d', '0075b460 000000000000004c 0002b234 FDE cie=00730230 pc=000000000606ca40..000000000606cc6a', '0075b874 000000000000004c 0002b648 FDE cie=00730230 pc=0000000006070500..00000000060705d8', '0075b9a8 0000000000000070 0002b77c FDE cie=00730230 pc=0000000006070810..0000000006070ab5', '007607a4 000000000000002c 00030578 FDE cie=00730230 pc=00000000060d5230..00000000060d52c5', '007607f0 000000000000002c 000305c4 FDE cie=00730230 pc=00000000060d52f0..00000000060d5385']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RELOCATIONS_EXACT = ['RELATIVE relocation records (readelf -r, .rela.dyn) pinning the', 'vtable and typeinfo slots this packet reads. Each line is', '"<r_offset> -> <addend>"; verified by verify.py against a', 'fresh readelf run. All addresses are node #115 virtual addresses.', '', 'StatisticsImpl vtable 0x64d2d88 (typeinfo N7rocksdb14StatisticsImplE):', '  typeinfo ptr @ 0x64d2d80 -> 0x64d2cf8 (typeinfo object 0x64d2cf8)', '  typeinfo name @ 0x64d2d00 -> 0x975500 (N7rocksdb14StatisticsImplE)', '  typeinfo base @ 0x64d2d08 -> 0x64d2ce0 (Statistics typeinfo 0x64d2ce0)', '  Statistics name @ 0x64d2ce8 -> 0x9754e0 (N7rocksdb10StatisticsE)', '  slot +0x00 @ 0x64d2d88 -> 0x6070ea0', '  slot +0x08 @ 0x64d2d90 -> 0x6071040', '  slot +0x10 @ 0x64d2d98 -> 0x609d760', '  slot +0x18 @ 0x64d2da0 -> 0x609dc40', '  slot +0x20 @ 0x64d2da8 -> 0x5d32560', '  slot +0x28 @ 0x64d2db0 -> 0x6095e70', '  slot +0x30 @ 0x64d2db8 -> 0x6096790', '  slot +0x38 @ 0x64d2dc0 -> 0x5d2e090', '  slot +0x40 @ 0x64d2dc8 -> 0x60956f0', '  slot +0x48 @ 0x64d2dd0 -> 0x609d0e0', '  slot +0x50 @ 0x64d2dd8 -> 0x60986b0', '  slot +0x58 @ 0x64d2de0 -> 0x6095710', '  slot +0x60 @ 0x64d2de8 -> 0x609de80', '  slot +0x68 @ 0x64d2df0 -> 0x609d980', '  slot +0x70 @ 0x64d2df8 -> 0x606fa20', '  slot +0x78 @ 0x64d2e00 -> 0x5d32a30', '  slot +0x80 @ 0x64d2e08 -> 0x5d2e770', '  slot +0x88 @ 0x64d2e10 -> 0x606fa30', '  slot +0x90 @ 0x64d2e18 -> 0x5d2ca10', '  slot +0x98 @ 0x64d2e20 -> 0x6070490', '  slot +0xa0 @ 0x64d2e28 -> 0x6070610', '  slot +0xa8 @ 0x64d2e30 -> 0x6070700', '  slot +0xb0 @ 0x64d2e38 -> 0x606fba0', '  slot +0xb8 @ 0x64d2e40 -> 0x6070dc0', '  slot +0xc0 @ 0x64d2e48 -> 0x6070c50', '  slot +0xc8 @ 0x64d2e50 -> 0x5d48960', '  slot +0xd0 @ 0x64d2e58 -> 0x606ffd0', '  slot +0xd8 @ 0x64d2e60 -> 0x606fef0', '  slot +0xe0 @ 0x64d2e68 -> 0x6070b30', '  slot +0xe8 @ 0x64d2e70 -> 0x6070810', '  slot +0xf0 @ 0x64d2e78 -> 0x6076030', '  slot +0xf8 @ 0x64d2e80 -> 0x606fa40', '', 'HistogramImpl vtable 0x64d2b80 (typeinfo N7rocksdb13HistogramImplE):', '  typeinfo ptr @ 0x64d2b78 -> 0x64d2b58 (typeinfo object 0x64d2b58)', '  typeinfo name @ 0x64d2b60 -> 0x9753f0 (N7rocksdb13HistogramImplE)', '  HistogramImpl vtable slots +0x00..+0x78 (16 slots; the table ends', '  before 0x64d2c00, where the next typeinfo object begins):', '  slot +0x00 @ 0x64d2b80 -> 0x5d89570', '  slot +0x08 @ 0x64d2b88 -> 0x5d8b3b0', '  slot +0x10 @ 0x64d2b90 -> 0x606b0c0', '  slot +0x18 @ 0x64d2b98 -> 0x606b120', '  slot +0x20 @ 0x64d2ba0 -> 0x606b1c0', '  slot +0x28 @ 0x64d2ba8 -> 0x606be40', '  slot +0x30 @ 0x64d2bb0 -> 0x606bc90', '  slot +0x38 @ 0x64d2bb8 -> 0x606af40', '  slot +0x40 @ 0x64d2bc0 -> 0x606af50', '  slot +0x48 @ 0x64d2bc8 -> 0x606af60', '  slot +0x50 @ 0x64d2bd0 -> 0x5eeb2e0', '  slot +0x58 @ 0x64d2bd8 -> 0x606b520', '  slot +0x60 @ 0x64d2be0 -> 0x606b530', '  slot +0x68 @ 0x64d2be8 -> 0x606b5c0', '  slot +0x70 @ 0x64d2bf0 -> 0x606b6b0', '  slot +0x78 @ 0x64d2bf8 -> 0x606bdd0', '', 'GOT slot read by the ToString delete check:', '  GOT @ 0x64ed2f0 -> 0x5d8b3b0 (HistogramImpl deleting destructor 0x5d8b3b0)', '', 'Ruled-out lookalike (NOT the statistics writer; see README):', '  data slot @ 0x64eab50 -> 0x5d356e0 (TableFactory installer 0x5d356e0)']

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

EXPECTED_RECORDS_EXACT = {'answer': {'producer_typeinfo': 'N7rocksdb14StatisticsImplE', 'producer_vtable': '0x64d2d88', 'slot_0xe8_callee': '0x6070810', 'slot_0xe8_role': "StatisticsImpl::ToString: renders the full statistics string (tickers then histograms) into the caller's std::string"}, 'base_commit': '05bc2de303c05525b71e7e257426e741bc66a390', 'bounded_question': 'What is the virtual produce callee behind slot 0xe8 in the stats-emit routine 0x5d52020, what writes the producer object at DB+0x548, and which vtable does it carry?', 'census': {'0x5d35c00': {'calls': 162, 'jumps': 2}, '0x5d52020': {'calls': 1, 'sites': ['0x5d7e339']}, '0x5d57770': {'calls': 2, 'sites': ['0x5d5879d', '0x5d753d4']}, '0x5d58720': {'calls': 0, 'relative': ['0x64c9638', '0x64cb3b0', '0x64cb890', '0x64cbe90']}, '0x5d8b3b0': {'calls': 0, 'relative': ['0x64d2b88', '0x64ed2f0']}, '0x5fcf060': {'calls': 252, 'jumps': 1}, '0x606b080': {'calls': 7}, '0x606b0c0': {'calls': 8, 'relative': ['0x64d2b90']}, '0x606bce0': {'calls': 0, 'jumps': 1, 'sites': ['0x606bdd8']}, '0x606bdd0': {'calls': 0, 'relative': ['0x64d2bf8']}, '0x606bdf0': {'calls': 1, 'jumps': 1, 'sites': ['0x6070595']}, '0x606ca40': {'calls': 244, 'jumps': 8}, '0x6070430': {'calls': 3, 'sites': ['0x60704ae', '0x6070895', '0x6076133']}, '0x6070500': {'calls': 3, 'sites': ['0x607064c', '0x607073c', '0x60709d8']}, '0x6070810': {'calls': 0, 'jumps': 0, 'leas': 0, 'qwords': ['0x11ce60'], 'relative': ['0x64d2e70']}, '0x60d5230': {'calls': 157, 'jumps': 1}, '0x60d52f0': {'calls': 669, 'jumps': 5}}, 'histogram_builder_0x6070500': {'fde': '0x6070500..0x60705d8', 'object_size': 968, 'object_vtable': '0x64d2b80', 'other_callers': ['0x607064c (FDE 0x6070610..0x60706c9)', '0x607073c (FDE 0x6070700..0x60707c1)'], 'shard_cell': 'base + shard*0xce40 + 0x598 + type*0x3c8', 'signature': 'HistogramImpl *build(HistogramImpl **out, StatisticsImpl *this, uint32_t type)'}, 'histogram_impl_object': {'fields': {'+0x00': 'min (u64, read as double for the struct +0x40 field)', '+0x08': 'max (u64, read as double for the struct +0x28 P100 field)', '+0x10': 'count (u64, struct +0x30 field)', '+0x18': 'sum (u64, struct +0x38 field)', '+0x390': 'bucket count, set by 0x606b080 from the BSS range 0x6505d20..0x6505d28', '+0x3a0': 'mutex (locked by 0x606b0c0 and 0x606bdf0)', '+0x3c0': 'zeroed by the builder'}, 'size': 968}, 'histogram_impl_vtable': {'address': '0x64d2b80', 'slot_0x08_evidence': 'RELATIVE record at 0x64d2b88 with addend 0x5d8b3b0; the same value is held by GOT slot 0x64ed2f0, which the ToString delete check compares against', 'slot_0x78_evidence': 'RELATIVE record at 0x64d2bf8 with addend 0x606bdd0; the thunk adds 8 to rdi and tail-jumps to 0x606bce0', 'slots': {'0x00': '0x5d89570', '0x08': '0x5d8b3b0', '0x10': '0x606b0c0', '0x18': '0x606b120', '0x20': '0x606b1c0', '0x28': '0x606be40', '0x30': '0x606bc90', '0x38': '0x606af40', '0x40': '0x606af50', '0x48': '0x606af60', '0x50': '0x5eeb2e0', '0x58': '0x606b520', '0x60': '0x606b530', '0x68': '0x606b5c0', '0x70': '0x606b6b0', '0x78': '0x606bdd0'}, 'typeinfo': '0x64d2b58', 'typeinfo_name': 'N7rocksdb13HistogramImplE'}, 'packet': 'RE-001-stats-produce-115', 'percentile_struct_0x606bce0': {'computed_but_unprinted': ['+0x18', '+0x20', '+0x40'], 'fde': '0x606bce0..0x606bdcd', 'fields': {'+0x00': 'P50 (from 0x606b500)', '+0x08': 'P95 (from 0x606b260 with constant 95.0 at 0x459640)', '+0x10': 'P99 (from 0x606b260 with constant 99.0 at 0x459258)', '+0x18': 'average (from 0x606b540; inference from size and position)', '+0x20': 'stddev (from 0x606b5d0; inference from size and position)', '+0x28': 'P100 = (double)max', '+0x30': 'count (u64)', '+0x38': 'sum (u64)', '+0x40': 'min as double'}, 'printed_by_format': ['+0x00', '+0x08', '+0x10', '+0x28', '+0x30', '+0x38'], 'signature': 'fill(HistogramImpl *hist+8, double *out9)'}, 'rebuild_caller_0x5d58720': {'behavior': 'locks db+0x700 via the instrumented acquire 0x606ca40, calls virtual slot 0x30 of src2, builds a temp options struct via 0x60c2e20, copies via 0x5d57770(dst, temp, src2), cleans up via 0x5d354b0 and 0x5d35770, unlocks db+0x700 via 0x60d52f0, returns dst', 'direct_calls': 0, 'fde': '0x5d58720..0x5d58809', 'signature': 'rebuild(dst, db, src2)', 'vtable_note': 'reached only through four vtable slots holding the same implementation; the four owning classes are not identified', 'vtable_slots': ['0x64c9638', '0x64cb3b0', '0x64cb890', '0x64cbe90']}, 'ruled_out_lookalike': {'consumer': 'data slot 0x64eab50 holds it (RELATIVE record); no direct calls', 'fde': '0x5d356e0..0x5d3576d', 'routine': '0x5d356e0', 'why_not_the_statistics_writer': 'it installs the object built by 0x60dbd80 under a _Sp_counted_ptr control whose vtable 0x64c8748 has typeinfo St15_Sp_counted_ptrIPN7rocksdb12TableFactoryE, i.e. a TableFactory shared_ptr, not a Statistics shared_ptr; same +0x548 offset, different object type'}, 'shared_ptr_copy_0x5d35c00': {'behavior': "dst control = src control; when the control is non-null, the use count at control+8 is bumped by one (plain addl when __libc_single_threaded, lock addl otherwise); no release of the destination's old control (copy-construction into fresh storage)", 'direct_calls': 162, 'fde': '0x5d35c00..0x5d35c26', 'signature': 'copy(control_slot *dst, control_slot *src)'}, 'statistics_impl_vtable': {'address': '0x64d2d88', 'base_name': 'N7rocksdb10StatisticsE', 'slot_0xe8_evidence': 'RELATIVE record at 0x64d2e70 with addend 0x6070810; no direct calls to 0x6070810 exist in the binary', 'slots': {'0x00': '0x6070ea0', '0x08': '0x6071040', '0x10': '0x609d760', '0x18': '0x609dc40', '0x20': '0x5d32560', '0x28': '0x6095e70', '0x30': '0x6096790', '0x38': '0x5d2e090', '0x40': '0x60956f0', '0x48': '0x609d0e0', '0x50': '0x60986b0', '0x58': '0x6095710', '0x60': '0x609de80', '0x68': '0x609d980', '0x70': '0x606fa20', '0x78': '0x5d32a30', '0x80': '0x5d2e770', '0x88': '0x606fa30', '0x90': '0x5d2ca10', '0x98': '0x6070490', '0xa0': '0x6070610', '0xa8': '0x6070700', '0xb0': '0x606fba0', '0xb8': '0x6070dc0', '0xc0': '0x6070c50', '0xc8': '0x5d48960', '0xd0': '0x606ffd0', '0xd8': '0x606fef0', '0xe0': '0x6070b30', '0xe8': '0x6070810', '0xf0': '0x6076030', '0xf8': '0x606fa40'}, 'typeinfo': '0x64d2cf8', 'typeinfo_base': '0x64d2ce0', 'typeinfo_name': 'N7rocksdb14StatisticsImplE'}, 'stats_copy_site': {'copies': {'dst+0x530..0x540': 'src+0x2a0..0x2b0 (16 bytes)', 'dst+0x540': 'src+0x2b0 (bool byte)', 'dst+0x548': 'src+0x2b8 (raw Statistics pointer)', 'dst+0x550': 'src+0x2c0 (control pointer, via 0x5d35c00)'}, 'host_callers': ['0x5d5879d (FDE 0x5d58720..0x5d58809)', '0x5d753d4 (FDE 0x5d74aa0..0x5d764c8)'], 'host_fde': '0x5d57770..0x5d586e3', 'host_routine': '0x5d57770', 'scope_note': 'only this site is pinned; the rest of the 0xf73-byte struct-copy routine is not modelled', 'window': '0x5d58249..0x5d5828c'}, 'stats_emit_0x5d52020': {'behavior': 'gates on DB+0x548; null -> nothing; otherwise calls vtable slot 0xe8 with (out, producer) and emits [%s:774] STATISTICS:\\n %s with file db/db_impl/db_impl.cc', 'emit_format_address': '0x4350a5', 'fde': '0x5d52020..0x5d520c1', 'file_string_address': '0x4451b9', 're_shipped_from': 'RE-001-stats-emit-52020-115', 'single_caller': '0x5d7e339'}, 'target': 'node #115', 'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'task': 'RE-001', 'ticker_getter_0x6070430': {'cell': 'base + shard*0xce40 + ticker*8', 'fde': '0x6070430..0x607047d', 'other_callers': ['0x60704ae (FDE 0x6070490..0x60704d2)', '0x6076133 (FDE 0x6076030..0x6076615, StatisticsImpl vtable slot 0xf0)'], 'shard_base': 'this+0x60', 'shard_bits': 'this+0x68', 'shard_stride': 52800, 'signature': 'uint64_t getTickerCount(StatisticsImpl *this, uint32_t ticker)'}, 'tostring_0x6070810': {'append_length_check': 'each line is appended only when 0x3fffffffffffffff - len(out) >= len(line), else __throw_length_error', 'delete_check': "after the slot-0x78 call the histogram object's vtable slot 1 is compared against GOT 0x64ed2f0 (0x5d8b3b0); equal -> plain operator delete with size 0x3c8, different -> virtual call of slot 1", 'fde': '0x6070810..0x6070ab5', 'histogram_entry': {'name_ptr': '+0x08', 'type_u32': '+0x00'}, 'histogram_entry_stride': 40, 'histogram_format': '%s P50 : %f P95 : %f P99 : %f P100 : %f COUNT : %lu SUM : %lu\n', 'histogram_format_address': '0x9609a0', 'histogram_vector_bss': '0x6506240', 'mutex': 'this+0x38, locked by 0x60d5230 on entry, unlocked by 0x60d52f0 before return', 'reserve': 20000, 'shrink_to_fit': 'reserve() with no size argument before return', 'signature': 'std::string ToString(std::string *out, StatisticsImpl *this)', 'ticker_entry': {'name_ptr': '+0x08', 'type_u32': '+0x00'}, 'ticker_entry_stride': 40, 'ticker_format': '%s COUNT : %lu\n', 'ticker_format_address': '0x44fd60', 'ticker_vector_bss': '0x6506260'}}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if frames_exact_mismatch((_packet / 'frames.txt').read_text().splitlines()):
        raise SystemExit('frames.txt exact mismatch')
    if relocations_exact_mismatch((_packet / 'relocations.txt').read_text().splitlines()):
        raise SystemExit('relocations.txt exact mismatch')
    if records_exact_mismatch(__import__('json').loads((_packet / 'records.json').read_text())):
        raise SystemExit('records.json exact mismatch')

def main():
    _exact_packet_check()
    check_digest()
    check_manifest()
    check_excerpts()
    check_raw_bytes()
    check_spots()
    check_frames()
    check_relocations()
    check_literals()
    check_census()
    check_records()
    check_tests()
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
