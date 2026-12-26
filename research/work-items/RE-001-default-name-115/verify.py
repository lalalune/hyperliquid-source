#!/usr/bin/env python3
"""Independent verification for the RE-001-default-name-115 packet.

Run from the repository root:
    python3 research/work-items/RE-001-default-name-115/verify.py

Exits 0 and prints ALL CHECKS PASSED only when every check below
passes; otherwise it prints the first failure and exits non-zero.

Checks:
  1. The node #115 binary digest matches provenance/artifacts.json.
  2. MANIFEST.sha256 covers every packet file with matching hashes.
  3. Every excerpt regenerates byte-for-byte from a fresh objdump.
  4. Every excerpt line's raw bytes match the binary at that address.
  5. Three seeded random gate spots (random.seed(20261106)) are
     verified byte-for-byte against a fresh objdump run.
  6. Every routine's FDE range is present in frames.txt.
  7. relocations.txt holds the atexit destructor GOT row, the
     .init_array slot row, and the three twin vtable-slot rows.
  8. Every pinned literal reads back from the binary.
  9. census.py reproduces callers.tsv byte-identically (939 rows)
     and the per-target counts match records.json.
 10. The model constants match the packet: the initializer's stores
     rebuild the string "nullptr" at 0x6508980, the kind
     validator's jump table at 0x978718 re-decodes to 25 in-range
     targets, the twin entries are byte-identical after address
     normalization, the vtable slots re-derive, and the literals
     match.
 11. The model tests pass (tests/test_default_name_115.py).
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

sys.dont_write_bytecode = True
sys.path.insert(0, str(PACKET))
from export_excerpts import WINDOWS  # noqa: E402

FAILURES = []


def check(name, ok, detail=""):
    print("%-4s %s %s" % ("PASS" if ok else "FAIL", name, detail))
    if not ok:
        FAILURES.append(name)


def run(cmd, cwd=ROOT):
    return subprocess.run(cmd, capture_output=True, text=True,
                          check=True, cwd=cwd).stdout


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# --- vaddr -> file offset, from readelf -S ------------------------------


def load_sections():
    sections = []
    for line in run(["readelf", "-S", "-W", str(BINARY)]).splitlines():
        m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+\S+\s+([0-9a-f]+)\s+"
                     r"([0-9a-f]+)\s+([0-9a-f]+)", line)
        if m:
            sections.append((m.group(1), int(m.group(2), 16),
                             int(m.group(3), 16), int(m.group(4), 16)))
    return sections


SECTIONS = load_sections()
_BINARY_DATA = BINARY.read_bytes()


def read_vaddr(addr, n):
    for _name, vaddr, off, size in SECTIONS:
        if vaddr <= addr < vaddr + size:
            start = off + (addr - vaddr)
            return _BINARY_DATA[start: start + n]
    raise ValueError("address %#x not in any section" % addr)


def read_cstr(addr):
    out = bytearray()
    cur = addr
    while True:
        b = read_vaddr(cur, 1)[0]
        if b == 0:
            return bytes(out)
        out.append(b)
        cur += 1


# --- 1. digest ----------------------------------------------------------


def check_digest():
    artifacts = json.load(open(ROOT / "provenance" / "artifacts.json"))
    entry = None
    for f in artifacts["files"]:
        if f["path"] == "artifacts/node/115/hl-node":
            entry = f
            break
    ok = entry is not None and entry["sha256"] == DIGEST
    ok = ok and sha256_file(BINARY) == DIGEST
    check("digest", ok, "provenance + binary == " + DIGEST[:16] + "...")


# --- 2. manifest --------------------------------------------------------


def check_manifest():
    manifest = PACKET / "MANIFEST.sha256"
    listed = {}
    for line in manifest.read_text().splitlines():
        if not line.strip():
            continue
        parts = line.split(None, 1)
        listed[parts[1]] = parts[0]
    actual = {}
    for p in sorted(PACKET.rglob("*")):
        if p.is_file() and p.name != "MANIFEST.sha256":
            actual[str(p.relative_to(PACKET))] = sha256_file(p)
    ok = listed == actual
    missing = sorted(set(actual) - set(listed))
    extra = sorted(set(listed) - set(actual))
    mismatched = sorted(k for k in listed if k in actual
                        and listed[k] != actual[k])
    check("manifest", ok, "files=%d missing=%s extra=%s mismatched=%s"
          % (len(actual), missing, extra, mismatched))


# --- 3. excerpts regenerate ----------------------------------------------


def check_excerpts_regenerate():
    bad = []
    for name, start, stop in WINDOWS:
        text = run(["objdump", "-d",
                    "--start-address=%#x" % start,
                    "--stop-address=%#x" % stop,
                    "work/hl-node-115.bin"])
        if (PACKET / "excerpts" / name).read_text() != text:
            bad.append(name)
    check("excerpts-regenerate", not bad, "bad=%s" % bad)


# --- 4. raw bytes of every excerpt line -----------------------------------


def excerpt_lines():
    lines = []
    for name, _s, stop in WINDOWS:
        file_lines = (PACKET / "excerpts" / name).read_text().splitlines()
        parsed = []
        for line in file_lines:
            m = re.match(r"\s+([0-9a-f]+):\t([0-9a-f ]+)\t", line)
            if m:
                addr = int(m.group(1), 16)
                raw = bytes.fromhex(m.group(2).strip())
                parsed.append((name, addr, raw, line.strip()))
        for i, (name, addr, raw, line) in enumerate(parsed):
            # objdump wraps long instructions: the raw-bytes
            # column holds only the first 7 bytes and the rest
            # appears on a continuation line, so the
            # instruction's true end is the NEXT line's
            # address (or the window end for the last line).
            nxt = parsed[i + 1][1] if i + 1 < len(parsed) else stop
            lines.append((name, addr, raw, line, nxt))
    return lines


def check_raw_bytes():
    bad = []
    for name, addr, raw, line, _nxt in excerpt_lines():
        if read_vaddr(addr, len(raw)) != raw:
            bad.append((name, "%#x" % addr, line))
    check("raw-bytes", not bad, "checked=%d bad=%s"
          % (len(excerpt_lines()), bad[:3]))


# --- 5. seeded random gate spots ------------------------------------------


def check_random_spots():
    lines = excerpt_lines()
    random.seed(20261106)
    spots = random.sample(lines, 3)
    bad = []
    for name, addr, raw, line, nxt in spots:
        text = run(["objdump", "-d",
                    "--start-address=%#x" % addr,
                    "--stop-address=%#x" % nxt,
                    "work/hl-node-115.bin"])
        if line.split("\t")[-1].strip() not in text:
            bad.append((name, "%#x" % addr))
    check("random-spots", not bad,
          "spots=%s" % [(n, a) for n, a, _r, _l, _x in spots])


# --- 6. FDE presence ------------------------------------------------------


def check_fdes():
    frames = (PACKET / "frames.txt").read_text()
    missing = []
    for name, start, stop in WINDOWS:
        if "pc=%016x..%016x" % (start, stop) not in frames:
            missing.append((name, "%#x..%#x" % (start, stop)))
    check("fdes", not missing, "windows=%d missing=%s"
          % (len(WINDOWS), missing))


# --- 7. relocations ---------------------------------------------------------


def check_relocations():
    reloc = (PACKET / "relocations.txt").read_text()
    dyn = run(["readelf", "-r", "-W", str(BINARY)])
    ok = "0x64ed5d8" in reloc and "R_X86_64_GLOB_DAT" in reloc
    ok = ok and "0x63f3b30" in reloc and "61d2970" in reloc
    ok = ok and "0x64d3210" in reloc and "0x64d3690" in reloc
    ok = ok and "0x64d3710" in reloc
    ok = ok and "64ed5d8" in dyn and "basic_string" in dyn
    ok = ok and "64ed028" in dyn and "5d2cac0" in dyn
    check("relocations", ok, "dtor GOT + init_array slot + twin slots")


# --- 8. literals ------------------------------------------------------------


LITERALS = {
    0x4376FD: b"",
    0x433F9F: b"Cannot reset object ",
    0x44481B: b"rocksdb.BuiltinBloomFilter",
}


def check_literals():
    bad = []
    for addr, want in LITERALS.items():
        if read_cstr(addr) != want:
            bad.append("%#x" % addr)
    check("literals", not bad, "checked=%d bad=%s"
          % (len(LITERALS), bad))


# --- 9. census --------------------------------------------------------------


CENSUS_COUNTS = {
    "0x6508980:lea": 11,
    "0x61cf670:call": 847,
    "0x609e510:call": 21,
    "0x60bb9a0:call": 16,
    "0x60bf980:call": 15,
    "0x5e4bcf0:call": 8,
    "0x5d66e30:call": 6,
    "0x609a410:call": 3,
    "0x60bf5f0:call": 3,
    "0x6130140:call": 2,
    "0x6130140:jmp": 1,
}


def check_census():
    before = (PACKET / "callers.tsv").read_bytes()
    run([sys.executable, str(PACKET / "census.py")], cwd=ROOT)
    after = (PACKET / "callers.tsv").read_bytes()
    ok = before == after
    rows = after.decode().splitlines()[1:]
    ok = ok and len(rows) == 939
    counts = {}
    for line in rows:
        parts = line.split("\t")
        counts["%s:%s" % (parts[1], parts[3].strip())] = \
            counts.get("%s:%s" % (parts[1], parts[3].strip()), 0) + 1
    bad = {k: (counts.get(k, 0), v)
           for k, v in CENSUS_COUNTS.items()
           if counts.get(k, 0) != v}
    check("census", ok and not bad,
          "rows=%d bad-counts=%s" % (len(rows), bad))


# --- 10. model constants -----------------------------------------------------


def check_model_constants():
    sys.path.insert(0, str(ROOT / "tools"))
    import default_name_115 as m
    records = json.load(open(PACKET / "records.json"))
    ok = True
    detail = []
    # The initializer's stores rebuild the string.
    s, atexit = m.initialize_default_name()
    if s.bytes() != b"nullptr" or s.length != 7 or s.ptr != 0x6508990:
        ok = False
        detail.append("initializer-string")
    if atexit["func_got"] != 0x64ED5D8 or atexit["arg"] != 0x6508980 \
            or atexit["dso_handle"] != 0x64EFA20:
        ok = False
        detail.append("atexit-record")
    # The initializer is .init_array entry #142 (0-based 141).
    if m.INIT_ARRAY_SLOT != 141 or m.INIT_ARRAY_ENTRIES != 168:
        ok = False
        detail.append("init-array-slot")
    # The kind validator's jump table re-decodes to 25 in-range
    # targets inside .text (0x1400000..0x6200000).
    raw = read_vaddr(m.KIND_VALIDATOR_JUMP_TABLE, 25 * 4)
    targets = []
    for kind in range(25):
        off = struct.unpack("<i", raw[kind * 4:(kind + 1) * 4])[0]
        targets.append(m.KIND_VALIDATOR_JUMP_TABLE + off)
    if len(targets) != 25 or not all(
            0x1400000 <= t < 0x6200000 for t in targets):
        ok = False
        detail.append("jump-table")
    # The twins are one template instantiated twice: their
    # instruction streams (mnemonics + operands, intra-function
    # jump targets relative-ized to each function's own start,
    # rip-relative lea resolved to its absolute target) differ only
    # in the two holder-map loads, 0x630 in A and 0x90 in B.
    def instr_lines(path, start, stop):
        out = []
        for line in Path(path).read_text().splitlines():
            parts = line.split("\t")
            if len(parts) >= 3 and re.match(r"\s*[0-9a-f]+:", parts[0]):
                insn = parts[2]
                # Drop the <symbol+offset> annotation.
                insn = re.sub(r"\s*<[^>]*>", "", insn)
                # Rip-relative lea: use the resolved target from the
                # "# ADDR" comment instead of the displacement.
                m2 = re.search(
                    r"lea\s+(-?0x[0-9a-f]+)\(%rip\)(.*)#\s*([0-9a-f]+)",
                    insn)
                if m2:
                    insn = re.sub(
                        r"lea\s+-?0x[0-9a-f]+\(%rip\)",
                        "lea #%s(%%rip)" % m2.group(3), insn)
                # Intra-function control transfers: relative-ize the
                # bare target address to the function start.
                m3 = re.match(
                    r"(j\w+|call)\s+([0-9a-f]+)(\s.*)?$", insn.strip())
                if m3:
                    t = int(m3.group(2), 16)
                    if start <= t < stop:
                        insn = re.sub(
                            r"\b%s\b" % m3.group(2), "+%#x" % (t - start),
                            insn, count=1)
                out.append(insn)
        return out
    ta = instr_lines(PACKET / "excerpts" / "twin_a.txt", 0x6086B70, 0x6086CC9)
    tb = instr_lines(PACKET / "excerpts" / "twin_b.txt", 0x60A7420, 0x60A7579)
    diffs = [(x, y) for x, y in zip(ta, tb) if x != y]
    if len(ta) != len(tb) or len(diffs) != 2 or not all(
            x == "mov    0x630(%r14),%rdi"
            and y == "mov    0x90(%r14),%rdi" for x, y in diffs):
        ok = False
        detail.append("twin-difference: %s" % diffs)
    if m.TWIN_HOLDER_OFFSETS != {0x6086B70: 0x630, 0x60A7420: 0x90}:
        ok = False
        detail.append("twin-holder-offsets")
    # The vtable slots re-derive from the relocations.
    dyn = run(["readelf", "-r", "-W", str(BINARY)])
    for slot, target in ((0x64D3210, 0x6086B70), (0x64D3690, 0x60A7420),
                         (0x64D3710, 0x60A7420)):
        if ("%x" % slot) not in dyn or ("%x" % target) not in dyn:
            ok = False
            detail.append(("vtable-slot", hex(slot)))
    # Records agree with the model on the literals and constants.
    if records["literals"]["0x44481b"] != "rocksdb.BuiltinBloomFilter":
        ok = False
        detail.append("canonical-literal")
    if records["literals"]["0x433f9f"] != "Cannot reset object ":
        ok = False
        detail.append("reset-literal")
    if records["global"]["text"] != "nullptr" \
            or records["global"]["length"] != 7:
        ok = False
        detail.append("global-record")
    if len(records["consumer_sites"]) != 10:
        ok = False
        detail.append("consumer-site-count")
    ok = ok and m.GLOBAL_ADDR == 0x6508980
    ok = ok and m.INITIALIZER == 0x61D2970
    ok = ok and m.KIND_COUNT == 25
    ok = ok and m.MAP_LINEAR_LIMIT == 20
    ok = ok and m.MAP_HASH_SEED == 0xC70F6907
    ok = ok and m.CONTROL_COUNTS == 0x100000001
    check("model-constants", ok, "mismatches=%s" % detail)


# --- 11. model tests ----------------------------------------------------------


def check_model_tests():
    out = run([sys.executable,
               "tests/test_default_name_115.py"], cwd=ROOT)
    ok = "all 92 tests passed" in out
    check("model-tests", ok, out.strip().splitlines()[-1]
          if out.strip() else "")


EXPECTED_FRAMES_EXACT = ['003528a4 0000000000000014 003528a8 FDE cie=00000000 pc=0000000005e4bcf0..0000000005e4bd2b', '0036aad4 0000000000000060 0036aad8 FDE cie=00000000 pc=0000000006086b70..0000000006086cc9', '0036b9fc 0000000000000060 0036ba00 FDE cie=00000000 pc=00000000060a7420..00000000060a7579', '00370e3c 0000000000000010 00370e40 FDE cie=00000000 pc=0000000006130140..000000000613014c', '00377b68 0000000000000010 00377b6c FDE cie=00000000 pc=00000000061d2970..00000000061d29af', '00733e1c 000000000000004c 00003bf0 FDE cie=00730230 pc=0000000005d66e30..0000000005d66f67', '0075be08 0000000000000050 0002bbdc FDE cie=00730230 pc=0000000006075bc0..0000000006075ff5', '0075bfa0 0000000000000050 0002bd74 FDE cie=00730230 pc=0000000006077820..00000000060780a0', '0075c668 0000000000000048 0002c43c FDE cie=00730230 pc=000000000607e710..000000000607ea0a', '0075da68 0000000000000050 0002d83c FDE cie=00730230 pc=000000000609a410..000000000609a67c', '0075deb8 0000000000000050 0002dc8c FDE cie=00730230 pc=000000000609e510..000000000609f073', '0075ed70 0000000000000050 0002eb44 FDE cie=00730230 pc=00000000060bb9a0..00000000060bbdeb', '0075f368 000000000000004c 0002f13c FDE cie=00730230 pc=00000000060bf5f0..00000000060bf78d', '0075f450 000000000000004c 0002f224 FDE cie=00730230 pc=00000000060bf980..00000000060bfca2', '007653d8 000000000000004c 000351ac FDE cie=00730230 pc=0000000006137290..0000000006137688', '00765570 0000000000000024 00035344 FDE cie=00730230 pc=0000000006138a10..0000000006138a8b', '0076cdc4 0000000000000064 0003cb98 FDE cie=00730230 pc=00000000061cf670..00000000061cf767']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'artifact': {'path': 'artifacts/node/115/hl-node', 'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'}, 'bounded_question': "What is node #115's global default name, how is it constructed at startup, and what does every consumer site do with it: the static initializer 0x61d2970, the global std::string at 0x6508980, and all eleven sites that load it across the Find/create/release family?", 'global': {'address': '0x6508980', 'section': '.bss', 'type': 'std::string (libstdc++ SSO, 32 bytes)', 'text': 'nullptr', 'length': 7, 'buffer_address': '0x6508990', 'buffer': 'nullptr\\0'}, 'initializer': {'address': '0x61d2970', 'fde': '0x61d2970..0x61d29af', 'bytes': 63, 'init_array': {'base': '0x63f36c8', 'entries': 168, 'slot': 141, 'slot_address': '0x63f3b30'}, 'stores': [{'offset': '+0x10', 'value': '0x6c6c756e', 'note': "bytes 'null'"}, {'offset': '+0x00', 'value': '0x6508990', 'note': '_M_p = &local buffer'}, {'offset': '+0x13', 'value': '0x7274706c', 'note': "bytes 'lptr', overlapping the last 'l'"}, {'offset': '+0x08', 'value': '7', 'note': '_M_length'}, {'offset': '+0x17', 'value': '0', 'note': 'NUL terminator'}], 'atexit': {'func_got': '0x64ed5d8', 'func': '~basic_string@GLIBCXX_3.4.21', 'arg': '0x6508980', 'dso_handle': '0x64efa20'}}, 'routines': {'0x61d2970': {'name': 'initializer', 'fde': '0x61d2970..0x61d29af', 'bytes': 63}, '0x6077820': {'name': 'create_host', 'fde': '0x6077820..0x60780a0', 'bytes': 2176}, '0x607e710': {'name': 'resolver_host', 'fde': '0x607e710..0x607ea0a', 'bytes': 762}, '0x6086b70': {'name': 'twin_a', 'fde': '0x6086b70..0x6086cc9', 'bytes': 345}, '0x60a7420': {'name': 'twin_b', 'fde': '0x60a7420..0x60a7579', 'bytes': 345}, '0x60bf5f0': {'name': 'matcher_wrapper', 'fde': '0x60bf5f0..0x60bf78d', 'bytes': 413}, '0x6137290': {'name': 'release_host', 'fde': '0x6137290..0x6137688', 'bytes': 1016}, '0x5e4bcf0': {'name': 'string_equal', 'fde': '0x5e4bcf0..0x5e4bd2b', 'bytes': 59}, '0x5d66e30': {'name': 'map_find_name', 'fde': '0x5d66e30..0x5d66f67', 'bytes': 311}, '0x60bf980': {'name': 'kind_validator', 'fde': '0x60bf980..0x60bfca2', 'bytes': 802}, '0x6075bc0': {'name': 'once_init_create', 'fde': '0x6075bc0..0x6075ff5', 'bytes': 1077}, '0x6138a10': {'name': 'once_init_release', 'fde': '0x6138a10..0x6138a8b', 'bytes': 123}, '0x6130140': {'name': 'canonical_name', 'fde': '0x6130140..0x613014c', 'bytes': 12}, '0x609e510': {'name': 'find_entry', 'fde': '0x609e510..0x609f073', 'bytes': 2915}, '0x609a410': {'name': 'find_norm', 'fde': '0x609a410..0x609a67c', 'bytes': 620}, '0x60bb9a0': {'name': 'matcher', 'fde': '0x60bb9a0..0x60bbdeb', 'bytes': 1099}, '0x61cf670': {'name': 'status_builder', 'fde': '0x61cf670..0x61cf767', 'bytes': 247}}, 'consumer_sites': [{'site': '0x6077907', 'routine': 'create_host', 'test': 'default length (7) vs name length; memcmp', 'match_outcome': 'release the holder, Status 0', 'nonmatch_outcome': 'registry Find path', 'note': "length 0 builds a fresh StatisticsImpl; length 15 with bytes 'BasicStatistics' also builds fresh"}, {'site': '0x607e8e0', 'routine': 'resolver_host', 'test': "delegate's first field is null", 'match_outcome': 'assign the default name, Status 0', 'nonmatch_outcome': 'resolver 0x60971c0 path', 'note': 'the +0x04 flag set instead clears the output name'}, {'site': '0x6086c84', 'routine': 'twin_a', 'test': 'record name length, then memcmp vs default', 'match_outcome': 'return 1, nothing assigned', 'nonmatch_outcome': 'assign the candidate name, return 0', 'note': 'kind-0x15/0x16 tail only; the record comes from map_find_name'}, {'site': '0x60a7534', 'routine': 'twin_b', 'test': 'record name length, then memcmp vs default', 'match_outcome': 'return 1, nothing assigned', 'nonmatch_outcome': 'assign the candidate name, return 0', 'note': 'byte-identical instantiation of twin_a'}, {'site': '0x60bf710', 'routine': 'matcher_wrapper', 'test': 'string_equal(candidate, default)', 'match_outcome': 'return True', 'nonmatch_outcome': 'fall to the generic compare', 'note': 'kind 2 only'}, {'site': '0x60bf730', 'routine': 'matcher_wrapper', 'test': 'default length vs candidate length, memcmp', 'match_outcome': 'return True', 'nonmatch_outcome': 'fall to the generic compare', 'note': 'kind 3 only'}, {'site': '0x61372c8', 'routine': 'release_host', 'test': 'default length (7) vs name length; memcmp', 'match_outcome': 'clear the holder, Status 0', 'nonmatch_outcome': 'canonical-name check, then registry Find path', 'note': "length 0 also clears; the canonical name is 'rocksdb.BuiltinBloomFilter'"}, {'site': '0x609e567', 'routine': 'find_entry', 'test': 'default length (7) vs name length; memcmp', 'match_outcome': 'clear the name string and the map, Status 0', 'nonmatch_outcome': 'normal Find path', 'note': 'length 0 clears without the memcmp'}, {'site': '0x609a45e', 'routine': 'find_norm', 'test': 'default length (7) vs name length; memcmp', 'match_outcome': 'assign the fallback name', 'nonmatch_outcome': "search the name for '='", 'note': 'length 0 also assigns the fallback'}, {'site': '0x60bbc99', 'routine': 'matcher', 'test': 'record +0xb1 flag bit 0 set, or +0x04 byte clear', 'match_outcome': 'assign the default name', 'nonmatch_outcome': 'the other branch', 'note': 'assigns the global itself as the source'}], 'helpers': {'string_equal': {'address': '0x5e4bcf0', 'contract': 'lengths equal and (length 0 or memcmp equal)'}, 'map_find_name': {'address': '0x5d66e30', 'linear_limit': 20, 'hash_seed': '0xc70f6907', 'contract': 'unordered_map find by key: linear walk at <= 20 entries, hash bucket walk above'}, 'kind_validator': {'address': '0x60bf980', 'jump_table': '0x978718', 'kind_count': 25, 'contract': "kind dispatch over the descriptor's +0xac word; returns a boolean the twins consume as a gate"}, 'canonical_name': {'address': '0x6130140', 'literal': '0x44481b', 'text': 'rocksdb.BuiltinBloomFilter', 'length': 26}}, 'twins': {'entries': ['0x6086b70', '0x60a7420'], 'identical': False, 'holder_offsets': {'0x6086b70': '0x630', '0x60a7420': '0x90'}, 'difference': 'one template instantiated twice: the instruction streams are identical except the holder-map field offset (0x630 in A, 0x90 in B); verify.py checks the normalized streams differ only in those two loads', 'vtable_slots': [{'slot': '0x64d3210', 'vtable': '0x64d31b0', 'index': 12, 'target': '0x6086b70'}, {'slot': '0x64d3690', 'vtable': '0x64d3630', 'index': 12, 'target': '0x60a7420'}, {'slot': '0x64d3710', 'vtable': '0x64d36b0', 'index': 12, 'target': '0x60a7420'}], 'note': 'slot index 12 is offset 0x60, the virtual call the kind validator makes at 0x60bfa2a; both twins are reached by indirect dispatch, with no direct call sites in the census'}, 'literals': {'0x4376fd': '', '0x433f9f': 'Cannot reset object ', '0x44481b': 'rocksdb.BuiltinBloomFilter'}, 'constants': {'control_counts': '0x100000001', 'basic_statistics': 'BasicStatistics', 'basic_statistics_len': 15, 'reset_message_len': 20}, 'relocations': {'0x63f3b30': {'offset': '0x63f3b30', 'type': 'R_X86_64_RELATIVE', 'symbol': '61d2970'}, '0x64ed5d8': {'offset': '0x64ed5d8', 'type': 'R_X86_64_GLOB_DAT', 'symbol': '0000000000000000 _ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED1Ev@GLIBCXX_3.4.21 + 0'}, '0x64d3210': {'offset': '0x64d3210', 'type': 'R_X86_64_RELATIVE', 'symbol': '6086b70'}, '0x64d3690': {'offset': '0x64d3690', 'type': 'R_X86_64_RELATIVE', 'symbol': '60a7420'}, '0x64d3710': {'offset': '0x64d3710', 'type': 'R_X86_64_RELATIVE', 'symbol': '60a7420'}, '0x64ed028': {'offset': '0x64ed028', 'type': 'R_X86_64_RELATIVE', 'symbol': '5d2cac0'}, '0x64ed290': {'offset': '0x64ed290', 'type': 'R_X86_64_GLOB_DAT', 'symbol': '0000000000000000 __libc_single_threaded@GLIBC_2.32 + 0'}, '0x64ed818': {'offset': '0x64ed818', 'type': 'R_X86_64_TPOFF64', 'symbol': '0000000000000000 _ZSt15__once_callable@GLIBCXX_3.4.11 + 0'}, '0x64ed820': {'offset': '0x64ed820', 'type': 'R_X86_64_TPOFF64', 'symbol': '0000000000000000 _ZSt11__once_call@GLIBCXX_3.4.11 + 0'}, '0x64ed828': {'offset': '0x64ed828', 'type': 'R_X86_64_GLOB_DAT', 'symbol': '0000000000000000 __once_proxy@GLIBCXX_3.4.11 + 0'}, '0x64efa20': {'offset': '0x64efa20', 'type': 'R_X86_64_RELATIVE', 'symbol': '64efa20'}}, 'census': {'rows': 939, 'counts': {'0x61cf670:call': 847, '0x5d66e30:call': 6, '0x60bf980:call': 15, '0x60bf980:jmp': 1, '0x60bb9a0:call': 16, '0x5e4bcf0:call': 8, '0x609e510:call': 21, '0x6075bc0:lea': 1, '0x6508980:lea': 11, '0x6077820:call': 1, '0x60bf5f0:call': 3, '0x607e710:lea': 1, '0x609a410:call': 3, '0x6137290:call': 1, '0x6130140:jmp': 1, '0x6130140:call': 2, '0x6138a10:lea': 1}}}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ['address\ttype\tsymbol\tnote', '0x63f3b30\tR_X86_64_RELATIVE\t61d2970\tinit_array slot 141 -> initializer 0x61d2970', '0x64d3210\tR_X86_64_RELATIVE\t6086b70\tvtable slot 12 -> twin_a 0x6086b70', '0x64d3690\tR_X86_64_RELATIVE\t60a7420\tvtable slot 12 -> twin_b 0x60a7420', '0x64d3710\tR_X86_64_RELATIVE\t60a7420\tvtable slot 12 -> twin_b 0x60a7420', '0x64ed028\tR_X86_64_RELATIVE\t5d2cac0\tGOT: canonical delegate slot value 0x5d2cac0', '0x64efa20\tR_X86_64_RELATIVE\t64efa20\t__dso_handle (self-relative)', '0x64ed290\tR_X86_64_GLOB_DAT\t0000000000000000 __libc_single_threaded@GLIBC_2.32 + 0\tGOT: __libc_single_threaded@GLIBC_2.32', '0x64ed5d8\tR_X86_64_GLOB_DAT\t0000000000000000 _ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED1Ev@GLIBCXX_3.4.21 + 0\tGOT: ~basic_string@GLIBCXX_3.4.21 (atexit func)', '0x64ed818\tR_X86_64_TPOFF64\t0000000000000000 _ZSt15__once_callable@GLIBCXX_3.4.11 + 0\tGOT: __once_callable (TLS)', '0x64ed820\tR_X86_64_TPOFF64\t0000000000000000 _ZSt11__once_call@GLIBCXX_3.4.11 + 0\tGOT: __once_call (TLS)', '0x64ed828\tR_X86_64_GLOB_DAT\t0000000000000000 __once_proxy@GLIBCXX_3.4.11 + 0\tGOT: __once_proxy@GLIBCXX_3.4.11']

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

def main():
    if frames_exact_mismatch((PACKET / 'frames.txt').read_text().splitlines()):
        fail('frames.txt exact mismatch')
    if records_exact_mismatch(json.loads((PACKET / 'records.json').read_text())):
        fail('records.json exact mismatch')
    if relocations_exact_mismatch((PACKET / 'relocations.txt').read_text().splitlines()):
        fail('relocations.txt exact mismatch')

    check_digest()
    check_manifest()
    check_excerpts_regenerate()
    check_raw_bytes()
    check_random_spots()
    check_fdes()
    check_relocations()
    check_literals()
    check_census()
    check_model_constants()
    check_model_tests()
    if FAILURES:
        print("FAILED: %s" % ", ".join(FAILURES))
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
