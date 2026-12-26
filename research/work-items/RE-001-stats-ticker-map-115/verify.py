"""Verify the RE-001-stats-ticker-map-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-stats-ticker-map-115/verify.py

Checks, in order (fails fast with a clear message):
  1. The target digest from provenance/artifacts.json.
  2. MANIFEST.sha256 covers every packet file and every hash matches.
  3. Every excerpt regenerates byte-for-byte from a fresh objdump
     run on the real binary (this subsumes the re-ship check for
     the three excerpts copied from #3362).
  4. Every instruction line in every excerpt matches the raw
     binary bytes at that address.
  5. Fixed spot instructions plus three seeded random gate spots
     (random.seed(20261106)) verify byte-for-byte.
  6. Every FDE range in frames.txt is present in a fresh readelf
     frame dump.
  7. Every RELATIVE record in relocations.txt is present in a
     fresh readelf -r dump.
  8. Every literal in records.json (strings, typeinfo names)
     reads back from the binary.
  9. The census reproduces: re-running census.py leaves
     callers.tsv byte-identical, and the per-routine counts and
     site lists in records.json match it.
 10. The vtable slot table in vtables.tsv re-derives from
     relocations.txt, and the model override maps match it.
 11. The model tests pass (tests/test_stats_ticker_map_115.py).

Exit 0 with ALL CHECKS PASSED, else exit 1.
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
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOWS = {
    "slotf0.txt": (0x6076030, 0x6076615),
    "cleanup_fragment.txt": (0x6075FF6, 0x607602A),
    "tree_erase.txt": (0x60700D0, 0x607042D),
    "ticker_getter.txt": (0x6070430, 0x607047D),
    "mutex_lock.txt": (0x60D5230, 0x60D52C5),
    "mutex_unlock.txt": (0x60D52F0, 0x60D5385),
    "rebuild.txt": (0x5D58720, 0x5D58809),
}

# (address, mnemonic text that must appear on that line)
SPOTS = [
    (0x6076030, "endbr64"),
    (0x6076065, "je"),
    (0x6076078, "call"),
    (0x60760F4, "call"),
    (0x60760F9, "lea"),
    (0x6076133, "call"),
    (0x6076190, "mov"),
    (0x60761E6, "call"),
    (0x607626D, "mov"),
    (0x607632D, "call"),
    (0x6076385, "call"),
    (0x607638A, "mov"),
    (0x60763DC, "call"),
    (0x6076541, "xor"),
    (0x60765F8, "call"),
    (0x6075FF6, "mov"),
    (0x6076005, "call"),
    (0x60700D0, "push"),
    (0x6070174, "call"),
    (0x6070430, "endbr64"),
    (0x6070477, "jb"),
    (0x5D58720, "endbr64"),
]

LINE_RE = re.compile(r"^\s*([0-9a-f]+):\t((?:[0-9a-f]{2} )*[0-9a-f]{2})(?:\s*\t| *$)")


def fail(message):
    print("FAIL: " + message)
    sys.exit(1)


def load_segments(data):
    """(vaddr, file offset, file size) for PT_LOAD segments."""
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
    out = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        (p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz,
         _memsz, _align) = struct.unpack_from("<IIQQQQQQ", data, off)
        if p_type == 1:
            out.append((p_vaddr, p_offset, p_filesz))
    return out


def va_to_off(segments, va):
    for vaddr, offset, filesz in segments:
        if vaddr <= va < vaddr + filesz:
            return va - vaddr + offset
    fail("address %#x not in a file-backed segment" % va)


EXPECTED_FRAMES_EXACT = ['00369900 0000000000000048 00369904 FDE cie=00000000 pc=00000000060700d0..000000000607042d', '0036994c 0000000000000010 00369950 FDE cie=00000000 pc=0000000006070430..000000000607047d', '007330c8 0000000000000044 00002e9c FDE cie=00730230 pc=0000000005d58720..0000000005d58809', '0075be80 0000000000000050 0002bc54 FDE cie=00730230 pc=0000000006076030..0000000006076615', '0075bed4 0000000000000020 0002bca8 FDE cie=00730230 pc=0000000006075ff6..000000000607602a', '007607a4 000000000000002c 00030578 FDE cie=00730230 pc=00000000060d5230..00000000060d52c5', '007607f0 000000000000002c 000305c4 FDE cie=00730230 pc=00000000060d52f0..00000000060d5385']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'base_commit': '05bc2de30', 'bounded_question': "What is the StatisticsImpl vtable slot-0xf0 routine 0x6076030, what does it compute end to end, and which classes own the four vtable slots that reach the DBImpl rebuild 0x5d58720 (#3362's open unknown)?", 'census': {'0x5d58720': {'calls': [], 'jumps': [], 'leas': [], 'note': 'qwords are the .rela.dyn addends of the four RELATIVE records that install rebuild in the DB-family vtables; there is no direct call or tail jump to rebuild anywhere in the binary.', 'qwords': 4, 'relative': ['0x64c9638', '0x64cb3b0', '0x64cb890', '0x64cbe90']}, '0x60700d0': {'calls': ['0x6070174', '0x6076078']}, '0x6070430': {'calls': ['0x60704ae', '0x6070895', '0x6076133']}, '0x6070500': {'calls': ['0x607064c', '0x607073c', '0x60709d8']}, '0x6070810': {'calls': [], 'qwords': 1, 'relative': ['0x64d2e70']}, '0x6075bc0': {'calls': [], 'leas': ['0x607788d']}, '0x6076030': {'calls': [], 'jumps': [], 'leas': [], 'note': 'qwords is the .rela.dyn addend of the RELATIVE record that installs the routine at StatisticsImpl slot 0xf0; there is no direct call to it anywhere in the binary.', 'qwords': 1, 'relative': ['0x64d2e78']}, '0x60d5230': {'calls': 157, 'jumps': ['0x606ca04']}, '0x60d52f0': {'calls': 669, 'jumps': ['0x5d53182', '0x5dfd030', '0x5e8633c', '0x5e86bde', '0x5e86c44']}}, 'db_vtables': {'classes': {'CompactedDBImpl': {'base_typeinfo': '0x64c9188', 'base_typeinfo_name': 'N7rocksdb6DBImplE', 'offset_to_top': 0, 'override_slots': ['0x10', '0x18', '0x50', '0x70', '0x78', '0xc8', '0xe0', '0xf0', '0x108', '0x128', '0x138', '0x228', '0x2e8', '0x308', '0x328', '0x340', '0x388', '0x3a0', '0x3b8', '0x4a0'], 'overrides': 20, 'typeinfo': '0x64cb598', 'typeinfo_name': 'N7rocksdb15CompactedDBImplE', 'typeinfo_name_address': '0x970070', 'vtable': '0x64cb5c0'}, 'DBImpl': {'base_typeinfo': '0x64c9120', 'base_typeinfo_name': 'N7rocksdb2DBE', 'base_typeinfo_name_address': '0x96cdc8', 'offset_to_top': 0, 'typeinfo': '0x64c9188', 'typeinfo_name': 'N7rocksdb6DBImplE', 'typeinfo_name_address': '0x96ce90', 'vtable': '0x64c9368'}, 'DBImplReadOnly': {'base_typeinfo': '0x64c9188', 'base_typeinfo_name': 'N7rocksdb6DBImplE', 'offset_to_top': 0, 'override_slots': ['0x10', '0x18', '0x50', '0x70', '0x78', '0x98', '0xc8', '0xe0', '0xf0', '0x108', '0x198', '0x1a8', '0x228', '0x250', '0x2e8', '0x308', '0x328', '0x340', '0x388', '0x3a0', '0x3b8', '0x4a0'], 'overrides': 22, 'typeinfo': '0x64cb0b8', 'typeinfo_name': 'N7rocksdb14DBImplReadOnlyE', 'typeinfo_name_address': '0x970050', 'vtable': '0x64cb0e0'}, 'DBImplSecondary': {'base_typeinfo': '0x64c9188', 'base_typeinfo_name': 'N7rocksdb6DBImplE', 'offset_to_top': 0, 'override_slots': ['0x10', '0x18', '0x50', '0x70', '0x78', '0x98', '0xc8', '0xe0', '0xf0', '0x108', '0x198', '0x1a8', '0x228', '0x238', '0x248', '0x250', '0x2e8', '0x308', '0x328', '0x340', '0x388', '0x3a0', '0x468', '0x498', '0x4a0', '0x4a8', '0x4b0'], 'overrides': 27, 'typeinfo': '0x64cbaa8', 'typeinfo_name': 'N7rocksdb15DBImplSecondaryE', 'typeinfo_name_address': '0x970120', 'vtable': '0x64cbbc0'}}, 'identical_slots': 121, 'note': 'Each vtable starts at gap+0x10 where the gap holds offset-to-top 0 (no relocation); the typeinfo pointer sits at vtable-0x08. All four share slot 0x2d0 -> 0x5d58720: no subclass overrides the rebuild method. The full 151-slot tables are in vtables.tsv.', 'rebuild_slot': '0x2d0', 'rebuild_target': '0x5d58720', 'slot_count': 151}, 'literals': {'strings': {'0x963298': 'basic_string: construction from null is not valid'}, 'typeinfo_names': {'0x96cdc8': 'N7rocksdb2DBE', '0x96ce90': 'N7rocksdb6DBImplE', '0x970050': 'N7rocksdb14DBImplReadOnlyE', '0x970070': 'N7rocksdb15CompactedDBImplE', '0x970120': 'N7rocksdb15DBImplSecondaryE', '0x9754e0': 'N7rocksdb10StatisticsE', '0x975500': 'N7rocksdb14StatisticsImplE'}}, 'mutex_lock_0x60d5230': {'address': '0x60d5230', 'calls': 157, 'contract': 'pthread_mutex_lock wrapper (re-shipped from #3362); called by the slot-0xf0 routine at 0x60760f4', 'fde': '0x60d5230..0x60d52c5', 'tail_jumps': ['0x606ca04']}, 'mutex_unlock_0x60d52f0': {'address': '0x60d52f0', 'calls': 669, 'contract': 'pthread_mutex_unlock wrapper (re-shipped from #3362); called by the slot-0xf0 routine at 0x6076385 and by its cleanup fragment at 0x6076005', 'fde': '0x60d52f0..0x60d5385', 'tail_jumps': ['0x5d53182', '0x5dfd030', '0x5e8633c', '0x5e86bde', '0x5e86c44']}, 'packet': 'RE-001-stats-ticker-map-115', 're_shipped_from': {'files': ['ticker_getter.txt', 'mutex_lock.txt', 'mutex_unlock.txt'], 'note': 'Copied byte-identical; verify.py regenerates every excerpt fresh from the binary and requires byte-equality, which subsumes the re-ship check.', 'packet': 'RE-001-stats-produce-115', 'pr': 3362}, 'rebuild_0x5d58720': {'address': '0x5d58720', 'contract': 'DBImpl rebuild from #3362: locks db+0x700 via the instrumented acquire 0x606ca40, builds a temp via 0x60c2e20, copies the statistics shared_ptr into DB+0x548, cleans up, unlocks', 'direct_calls': 0, 'fde': '0x5d58720..0x5d58809', 'size_bytes': 233, 'vtable_slots': ['0x64c9638', '0x64cb3b0', '0x64cb890', '0x64cbe90']}, 'slot_f0_0x6076030': {'address': '0x6076030', 'fde': '0x6076030..0x6076615', 'map_header': 'header at out+0x08 (colour +0x08, root +0x10, left +0x18, right +0x20, count +0x28)', 'mutex': 'this+0x38 (lock 0x60d5230, unlock 0x60d52f0)', 'node_layout': 'RB-tree node 0x48 bytes: colour/parent/left/right at +0x00/+0x08/+0x10/+0x18, std::string key at +0x20 (pointer +0x20, length +0x28, SSO buffer +0x30), u64 value at +0x40', 'returns': 'false (0) iff out is null, without locking; true (1) after the fill, including an empty ticker vector', 'signature': '(this: StatisticsImpl*, out: map<string, uint64_t>*) -> bool', 'size_bytes': 1493, 'steps': ['Null map: return false immediately, no lock taken.', 'Free the old map contents: walk the tree from the root at out+0x10, freeing each right subtree through _Rb_tree::_M_erase 0x60700d0, each heap string buffer (skipped when the string pointer equals its own SSO buffer at node+0x30) with its length+1, and each 0x48-byte node; then re-initialise the header (root out+0x10 = 0, left out+0x18 and right out+0x20 = &header at out+0x08, count out+0x28 = 0).', 'Lock the mutex at this+0x38 via 0x60d5230 (call site 0x60760f4).', 'Walk the BSS ticker vector at 0x6506260 ({begin, end} of 0x28-byte entries: u32 ticker id at +0x00, name pointer at +0x08), in vector order; an empty vector jumps straight to unlock.', 'Per entry: sum the ticker over its shards via 0x6070430(this, id) (call site 0x6076133); build a std::string key from the name (inline SSO buffer at rsp+0x80 for length <= 15, heap buffer via _M_create above that; a null name throws logic_error with the message at 0x963298).', 'Insert through the inlined RB-tree lower_bound (memcmp on the shared prefix, then the length difference against the 0x80000000 bound) plus _Rb_tree_insert_and_rebalance for a new node (0x48 bytes; key string copied into the node, length+1 bytes including the terminator); a key already present keeps its node and takes the new summed value at node+0x40 (last duplicate wins).', 'Unlock via 0x60d52f0 (call site 0x6076385) and return true.', 'Exception path: the landing pads funnel into the shared cleanup fragment 0x6075ff6..0x607602a (its own FDE), which disposes the temp string, unlocks the mutex, checks the stack canary and resumes unwinding.'], 'ticker_vector': '0x6506260', 'vtable': '0x64d2d88', 'vtable_slot': '0xf0', 'vtable_slot_record': '0x64d2e78 -> 0x6076030'}, 'statistics_impl_vtable': {'base': '0x64d2d88', 'base_typeinfo': '0x64d2ce0', 'base_typeinfo_name': 'N7rocksdb10StatisticsE', 'base_typeinfo_name_address': '0x9754e0', 'slot_count': 32, 'slots': {'0xe8': '0x6070810 (StatisticsImpl::ToString, #3362)', '0xf0': '0x6076030 (ticker-map fill, this packet)'}, 'typeinfo': '0x64d2cf8', 'typeinfo_name': 'N7rocksdb14StatisticsImplE', 'typeinfo_name_address': '0x975500'}, 'target': 'node #115', 'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'task': 'RE-001', 'ticker_getter_0x6070430': {'address': '0x6070430', 'callers': ['0x60704ae (FDE 0x6070490..0x60704d2)', '0x6070895 (ToString 0x6070810)', '0x6076133 (slot 0xf0 0x6076030)'], 'contract': 'sum over 2**(u8 at this+0x68) shards of the u64 at *(this+0x60) + shard*0xce40 + ticker*8 (ticker is zero-extended from u32)', 'fde': '0x6070430..0x607047d', 'size_bytes': 77}, 'tree_erase_0x60700d0': {'address': '0x60700d0', 'callers': ['0x6070174 (self-recursion)', '0x6076078 (slot 0xf0 0x6076030)'], 'contract': "_Rb_tree::_M_erase: recursively free the subtree rooted at the argument node (right spine unrolled, self-recursion at 0x6070174); per node, free the heap string buffer when the key pointer differs from the node's SSO buffer at node+0x30 (length+1 bytes), then free the 0x48-byte node; a null argument returns at once", 'fde': '0x60700d0..0x607042d', 'size_bytes': 861}, 'unknowns': ['The public C++ name of the slot-0xf0 routine is not established from the stripped binary; it is described by its observed behaviour (ticker-map fill) and its vtable slot, not by a source-level name.', 'The RocksDB source-level name of the DB virtual method at slot 0x2d0 (rebuild 0x5d58720) is not established; only its binary behaviour (#3362) and its four owning classes are pinned.', 'The neighbouring routine at FDE 0x6075bc0..0x6075ff5 (one lea reference from 0x607788d, no direct calls) is not examined; its role is open.', 'The routine at FDE 0x6070490..0x60704d2, the third direct caller of the ticker getter, is not mapped; only its call site 0x60704ae is recorded.', 'The deeper base of the Statistics typeinfo (0x64d34a0, pointed to by 0x64d2ce0+0x10) is not resolved.']}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_SHA256 = '84746874f30cf84b36ff713d28aa6338f2b0c90a06b3c342c6aa3d4426d4769c'

def relocations_exact_mismatch(content):
    return None if hashlib.sha256(content).hexdigest() == EXPECTED_RELOCATIONS_SHA256 else 'relocations.txt'

def main():
    if frames_exact_mismatch((PACKET / 'frames.txt').read_text().splitlines()):
        fail('frames.txt exact mismatch')
    if records_exact_mismatch(json.loads((PACKET / 'records.json').read_text())):
        fail('records.json exact mismatch')
    if relocations_exact_mismatch((PACKET / 'relocations.txt').read_bytes()):
        fail('relocations.txt exact mismatch')

    data = BINARY.read_bytes()
    segments = load_segments(data)
    records = json.loads((PACKET / "records.json").read_text())

    # 1. Target digest.
    artifacts = json.loads((ROOT / "provenance" / "artifacts.json").read_text())
    digest = None
    for entry in artifacts["files"]:
        if entry["path"] == "artifacts/node/115/hl-node":
            digest = entry["sha256"]
    if digest != TARGET_SHA256:
        fail("provenance digest mismatch: %r" % digest)
    if hashlib.sha256(data).hexdigest() != TARGET_SHA256:
        fail("binary digest mismatch")
    print("digest OK")

    # 2. Manifest.
    manifest = {}
    for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
        if not line.strip():
            continue
        digest_hex, name = line.split(None, 1)
        manifest[name.strip()] = digest_hex
    packet_files = sorted(p.name for p in PACKET.iterdir()
                          if p.is_file() and p.name != "MANIFEST.sha256")
    if sorted(manifest) != packet_files:
        fail("manifest file list mismatch: %s vs %s"
             % (sorted(manifest), packet_files))
    for name, digest_hex in manifest.items():
        actual = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
        if actual != digest_hex:
            fail("manifest hash mismatch for %s" % name)
    print("manifest OK (%d files)" % len(manifest))

    # 3 + 4. Excerpt regeneration and raw bytes.
    all_lines = []  # (address, bytes, text) for the random gate spots
    for name, (start, stop) in sorted(WINDOWS.items()):
        text = subprocess.run(
            ["objdump", "-d", "--start-address=%#x" % start,
             "--stop-address=%#x" % stop, "work/hl-node-115.bin"],
            capture_output=True, text=True, check=True, cwd=ROOT).stdout
        stored = (PACKET / name).read_text()
        if text != stored:
            fail("excerpt %s differs from a fresh objdump run" % name)
        for line in stored.splitlines():
            match = LINE_RE.match(line)
            if not match:
                continue
            addr = int(match.group(1), 16)
            raw = bytes(int(b, 16) for b in match.group(2).split())
            off = va_to_off(segments, addr)
            if data[off:off + len(raw)] != raw:
                fail("excerpt %s line %#x bytes mismatch" % (name, addr))
            all_lines.append((addr, raw, line))
    print("excerpts OK (%d windows, %d instruction lines byte-checked)"
          % (len(WINDOWS), len(all_lines)))

    # 5. Fixed spots + three seeded random gate spots.
    by_addr = {addr: line for addr, _raw, line in all_lines}
    for addr, mnemonic in SPOTS:
        if addr not in by_addr or mnemonic not in by_addr[addr]:
            fail("spot %#x (%s) not found" % (addr, mnemonic))
    rng = random.Random(20261106)
    chosen = rng.sample(all_lines, 3)
    for addr, raw, line in chosen:
        off = va_to_off(segments, addr)
        if data[off:off + len(raw)] != raw:
            fail("random gate spot %#x bytes mismatch" % addr)
    print("spots OK (%d fixed + 3 random: %s)"
          % (len(SPOTS),
             ", ".join("%#x" % addr for addr, _r, _l in chosen)))

    # 6. Frames.
    frames_text = subprocess.run(
        ["readelf", "--debug-dump=frames", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    for line in (PACKET / "frames.txt").read_text().splitlines():
        if line.strip() and line.strip() not in frames_text:
            fail("frames.txt line missing from fresh readelf: %s" % line)
    print("frames OK")

    # 7. Relocations.
    reloc_text = subprocess.run(
        ["readelf", "-r", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    for line in (PACKET / "relocations.txt").read_text().splitlines():
        if line.strip() and line.strip() not in reloc_text:
            fail("relocations.txt line missing from fresh readelf: %s" % line)
    print("relocations OK")

    # 8. Literals.
    literals = records["literals"]
    for addr_hex, want in literals["strings"].items():
        addr = int(addr_hex, 16)
        off = va_to_off(segments, addr)
        end = data.find(b"\x00", off)
        got = data[off:end].decode()
        if got != want:
            fail("string at %s: got %r, want %r" % (addr_hex, got, want))
    for addr_hex, want in literals["typeinfo_names"].items():
        addr = int(addr_hex, 16)
        off = va_to_off(segments, addr)
        end = data.find(b"\x00", off)
        if data[off:end].decode() != want:
            fail("typeinfo name at %s mismatch" % addr_hex)
    print("literals OK")

    # 9. Census reproduction.
    before = (PACKET / "callers.tsv").read_bytes()
    subprocess.run([sys.executable, str(PACKET / "census.py")],
                   capture_output=True, text=True, check=True, cwd=ROOT)
    after = (PACKET / "callers.tsv").read_bytes()
    if before != after:
        fail("census.py did not reproduce callers.tsv")
    rows = {}
    for line in after.decode().splitlines()[1:]:
        if not line.strip():
            continue
        site, target, _caller, kind = line.split("\t")
        rows.setdefault(target, {"call": [], "tail jump": [], "lea": []})
        rows[target][kind].append(site)
    census = records["census"]
    for target_hex, entry in census.items():
        got = rows.get(target_hex, {"call": [], "tail jump": [], "lea": []})
        for kind in ("calls", "jumps", "leas"):
            want = entry.get(kind)
            if want is None:
                continue
            key = {"calls": "call", "jumps": "tail jump",
                   "leas": "lea"}[kind]
            if isinstance(want, int):
                if len(got[key]) != want:
                    fail("census %s %s: got %d, want %d"
                         % (target_hex, kind, len(got[key]), want))
            else:
                if sorted(got[key]) != sorted(want):
                    fail("census %s %s sites mismatch: %r vs %r"
                         % (target_hex, kind, got[key], want))
    print("census OK")

    # 10. Vtable slots re-derived.
    reloc_map = {}
    for line in (PACKET / "relocations.txt").read_text().splitlines():
        match = re.match(r"\s*([0-9a-f]+)\s+[0-9a-f]+\s+R_X86_64_RELATIVE\s+([0-9a-f]+)", line)
        if match:
            reloc_map[int(match.group(1), 16)] = int(match.group(2), 16)
    tables = {}
    for line in (PACKET / "vtables.tsv").read_text().splitlines()[1:]:
        if not line.strip():
            continue
        slot, dbimpl, readonly, compacted, secondary = line.split("\t")
        tables[int(slot, 16)] = {
            "DBImpl": int(dbimpl, 16),
            "DBImplReadOnly": int(readonly, 16),
            "CompactedDBImpl": int(compacted, 16),
            "DBImplSecondary": int(secondary, 16),
        }
    if len(tables) != 151:
        fail("vtables.tsv does not hold 151 slots")
    vtables = {"DBImpl": 0x64C9368, "DBImplReadOnly": 0x64CB0E0,
               "CompactedDBImpl": 0x64CB5C0, "DBImplSecondary": 0x64CBBC0}
    for name, base in vtables.items():
        for slot, want in tables.items():
            got = reloc_map.get(base + slot)
            if got != want[name]:
                fail("vtable %s slot %#x: got %#x, want %#x"
                     % (name, slot, got if got else -1, want[name]))
    # StatisticsImpl vtable slots from records.json.
    stats = records["statistics_impl_vtable"]
    for slot_hex, target in stats["slots"].items():
        slot = int(slot_hex, 16)
        want = int(target.split()[0], 16)
        got = reloc_map.get(int(stats["base"], 16) + slot)
        if got != want:
            fail("StatisticsImpl slot %s: got %#x, want %#x"
                 % (slot_hex, got if got else -1, want))
    # Model override maps match vtables.tsv.
    sys.path.insert(0, str(ROOT / "tools"))
    import stats_ticker_map_115 as model
    for name, overrides in model.DB_OVERRIDES.items():
        got = {slot: tables[slot][name] for slot in tables
               if tables[slot][name] != tables[slot]["DBImpl"]}
        if got != overrides:
            fail("model override map mismatch for %s" % name)
    if model.DB_VTABLES["DBImpl"][0] != 0x64C9368:
        fail("model DBImpl vtable address mismatch")
    print("records re-derived OK")

    # 11. Model tests.
    result = subprocess.run(
        [sys.executable, str(ROOT / "tests" / "test_stats_ticker_map_115.py")],
        capture_output=True, text=True, cwd=ROOT)
    if result.returncode != 0:
        fail("model tests failed:\n" + result.stdout + result.stderr)
    print("model tests OK: " + result.stdout.strip().splitlines()[0])

    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
