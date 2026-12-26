"""Checker for the RE-001-skiplist-rep-factory-115 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-skiplist-rep-factory-115/verify.py

Checks, in order: the work binary digest against the provenance
entry; MANIFEST.sha256 against every packet file; the re-shipped
holder ctor excerpt against its pinned SHA-256 value; excerpt
regeneration byte-for-byte against a fresh objdump run; every
excerpt instruction byte-for-byte against the raw binary
(objdump splits a few long instructions across two lines; the
parser accumulates those continuations); spot instructions
byte-for-byte against a fresh objdump run and the raw binary
(three random ones among them: 0x60636d1, 0x605e0f4, 0x5f104e9);
the FDE ranges in frames.txt against a fresh frame dump; the
relocation set against a fresh relocation dump (89 records: the
five vtable groups' 70 function slots plus the five typeinfo
pointers, the five typeinfo name pointers and the four base
pointers, the canonical GOT entry, and the eight qword-file
offsets of the RELATIVE addends); the message literals against
the raw binary; census consistency (callers.tsv against a fresh
census run: every pinned routine's direct calls, tail jumps,
lea references, stored qwords and RELATIVE addends, and the
callers.tsv caller function against the smallest enclosing
FDE range from a fresh frame dump); the semantic records
(re-deriving the factory product fields, the arena init and
sub-init fields, the owner dispatch gate, the holder teardown,
the vtable slot tables against relocations.txt, and the
typeinfo names via c++filt); and the model tests in
tests/test_skiplist_rep_factory_115.py.
Prints ALL CHECKS PASSED on success, else raises.
"""

import hashlib
import importlib.util
import json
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
    ("factory.txt", 0x6063640, 0x6063752),
    ("holder_ctor.txt", 0x6064440, 0x6064551),
    ("arena_init.txt", 0x605E010, 0x605E163),
    ("arena_subinit.txt", 0x605DD90, 0x605DFCD),
    ("small_init.txt", 0x605E810, 0x605E826),
    ("huge_align.txt", 0x605CFA0, 0x605CFD6),
    ("arena_stat.txt", 0x5F04DA0, 0x5F04DAC),
    ("fwd_slot20.txt", 0x5F04D90, 0x5F04D9D),
    ("fwd_rep_slot19.txt", 0x5F04D80, 0x5F04D8D),
    ("noop_rep_slot10.txt", 0x5F04D50, 0x5F04D55),
    ("noop_rep_slot11.txt", 0x5F04D60, 0x5F04D65),
    ("owner_window.txt", 0x5F104CD, 0x5F105A0),
    ("owner_noncanon.txt", 0x5F10C40, 0x5F10C53),
]

# Re-shipped byte-identical from the holder packet (#3272).
RESHIPPED_SHA = {
    "holder_ctor.txt": "e0440004638724fd7926244cf19f96f7b14ce424464fdd1ce7afb7a02ebdbd8f",
}

# (target, expected direct calls, expected tail jumps, expected leas)
EXPECTED_CENSUS = {
    0x5F04D50: (0, 0, 0), 0x5F04D60: (0, 0, 0),
    0x5F04D80: (0, 0, 0), 0x5F04D90: (0, 0, 0),
    0x5F04DA0: (0, 0, 0), 0x5F10180: (1, 0, 0),
    0x5F103F0: (2, 0, 0), 0x5F10D00: (0, 0, 0),
    0x5F117A0: (0, 0, 0), 0x5F11C40: (0, 0, 0),
    0x605CC30: (37, 2, 0), 0x605CFA0: (2, 0, 0),
    0x605D7B0: (8, 0, 0), 0x605DD90: (19, 0, 0),
    0x605E010: (1, 0, 0), 0x605E170: (2, 0, 0),
    0x605E810: (1, 0, 0), 0x6063640: (1, 0, 0),
    0x6064440: (5, 0, 0),
    0x63F0A50: (61130, 0, 0), 0x63F0A60: (1530, 1, 0),
    0x63F0A80: (287, 0, 0), 0x63F0AA0: (652, 0, 0),
    0x63F0B20: (11, 0, 0), 0x63F0D70: (6391, 0, 0),
    0x63F0D80: (11706, 898, 0), 0x63F0DB0: (5778, 2, 0),
    0x63F0DC0: (6140, 65, 0), 0x63F0DD0: (1935, 0, 0),
    0x63F0DE0: (1380, 0, 0), 0x63F0E10: (1069, 0, 0),
    0x63F0E30: (201, 0, 0), 0x63F0F00: (442, 2, 0),
    0x63F0F90: (277, 0, 0), 0x63F0FA0: (38, 0, 0),
    0x63F1040: (100, 0, 0), 0x63F13A0: (4, 0, 0),
    0x63F13B0: (2, 0, 0),
}

# File offsets of .rela.dyn RELATIVE addends naming the target
# (these are file offsets, not stored data qwords).
EXPECTED_QWORDS = {
    0x5F04D50: ["0x11ac40", "0x11b3c0", "0x11bb40", "0x15dbd0"],
    0x5F04D60: ["0x11ac58", "0x11b3d8", "0x11bb58", "0x11c098",
                "0x15dbe8"],
    0x5F04D80: ["0x11bc18", "0x11c158", "0x15dc00"],
    0x5F04D90: ["0x11af70", "0x11b6f0", "0x11be70", "0x11c4d0",
                "0x15dc18"],
    0x5F04DA0: ["0x10bf28"],
    0x5F10180: ["0x10bec8"],
    0x5F10D00: ["0x10bee0"],
    0x5F117A0: ["0x10bf10"],
    0x5F11C40: ["0x10bef8"],
    0x605CC30: ["0x11a730"],
    0x605D7B0: ["0x11a778"],
    0x6063640: ["0x11be58"],
}

# Number of RELATIVE records whose addend is the target.
EXPECTED_RELATIVE = {
    0x5F04D50: 4, 0x5F04D60: 5, 0x5F04D80: 3, 0x5F04D90: 5,
    0x5F04DA0: 1, 0x5F10180: 1, 0x5F10D00: 1, 0x5F117A0: 1,
    0x5F11C40: 1, 0x605CC30: 1, 0x605D7B0: 1, 0x6063640: 1,
}

SPOT_BYTES = {
    0x6063640: "f30f1efa",
    0x6063687: "48b80c00040000000020",
    0x60636D1: "ff5018",
    0x605E010: "f30f1efa",
    0x605E0F4: "e897fcffff",
    0x605DD90: "f30f1efa",
    0x605DDB8: "e8e3f1ffff",
    0x605DF33: "4c89a3d8080000",
    0x5F104CD: "498bbda8020000",
    0x5F104E9: "4c3b1590d25d00",
    0x5F10517: "e8243f1500",
    0x5F10530: "e80b311500",
    0x605CFA0: "f30f1efa",
    0x5F04D90: "f30f1efa",
    0x5F04DA0: "f30f1efa",
    0x605E810: "f30f1efa",
    0x5F04D80: "f30f1efa",
    0x5F04D50: "f30f1efa",
    0x5F10C40: "488b542420",
}

TAB = chr(9)
LINE_RE = re.compile("^ *([0-9a-f]+):" + TAB + "([0-9a-f ]+?)" + TAB + "(.*)$")
CONT_RE = re.compile("^ *([0-9a-f]+):" + TAB + "([0-9a-f ]+?) *$")


def fail(message):
    raise AssertionError(message)


def load_segments(data):
    """(offset, vaddr, filesz) for every PT_LOAD segment."""
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
    out = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        (p_type, _f, p_offset, p_vaddr, _p, p_filesz,
         _m, _a) = struct.unpack_from("<IIQQQQQQ", data, off)
        if p_type == 1:
            out.append((p_offset, p_vaddr, p_filesz))
    return out


def va_to_off(segments, va):
    for off, vaddr, size in segments:
        if vaddr <= va < vaddr + size:
            return off + (va - vaddr)
    return None


def parse_excerpt(text):
    """[(address, bytes)] for one excerpt, merging objdump
    continuation lines into the previous instruction."""
    ins = []
    for line in text.splitlines():
        m = LINE_RE.match(line)
        if m:
            raw = m.group(2).replace(" ", "")
            ins.append([int(m.group(1), 16), bytes.fromhex(raw)])
            continue
        m = CONT_RE.match(line)
        if m and ins:
            raw = m.group(2).replace(" ", "")
            ins[-1][1] += bytes.fromhex(raw)
            continue
    return [(a, b) for a, b in ins]


def check_digest(data):
    got = hashlib.sha256(data).hexdigest()
    if got != DIGEST:
        fail("binary digest mismatch: %s != %s" % (got, DIGEST))
    print("digest ok")


def check_manifest():
    lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
    seen = set()
    for line in lines:
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        name = name.lstrip("*").strip()
        seen.add(name)
        got = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
        if got != digest:
            fail("manifest mismatch for %s" % name)
    files = {p.name for p in PACKET.iterdir()
             if p.is_file() and p.name != "MANIFEST.sha256"}
    if seen != files:
        fail("manifest file set mismatch: extra=%s missing=%s"
             % (sorted(seen - files), sorted(files - seen)))
    print("manifest ok (%d files)" % len(seen))


def check_reshipped():
    for name, want in RESHIPPED_SHA.items():
        got = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
        if got != want:
            fail("re-shipped %s changed: %s != %s" % (name, got, want))
    print("re-shipped excerpts ok (%d)" % len(RESHIPPED_SHA))


def check_excerpts(segments, data):
    for name, start, stop in WINDOWS:
        fresh = subprocess.run(
            ["objdump", "-d", "--start-address=%#x" % start,
             "--stop-address=%#x" % stop, "work/hl-node-115.bin"],
            capture_output=True, text=True, check=True,
            cwd=ROOT).stdout
        stored = (PACKET / name).read_text()
        if fresh != stored:
            fail("excerpt %s does not match a fresh objdump run" % name)
        for addr, raw in parse_excerpt(stored):
            off = va_to_off(segments, addr)
            if off is None:
                fail("excerpt %s: no file offset for %#x" % (name, addr))
            if data[off:off + len(raw)] != raw:
                fail("excerpt %s: bytes mismatch at %#x" % (name, addr))
    print("excerpts ok (%d windows)" % len(WINDOWS))


def check_spots(segments, data):
    for addr, expect in SPOT_BYTES.items():
        fresh = subprocess.run(
            ["objdump", "-d", "--start-address=%#x" % addr,
             "--stop-address=%#x" % (addr + 16),
             "work/hl-node-115.bin"],
            capture_output=True, text=True, check=True,
            cwd=ROOT).stdout
        ins = parse_excerpt(fresh)
        if not ins or ins[0][0] != addr:
            fail("spot %#x: no instruction at that address" % addr)
        raw = ins[0][1]
        if raw.hex() != expect:
            fail("spot %#x: %s != %s" % (addr, raw.hex(), expect))
        off = va_to_off(segments, addr)
        if data[off:off + len(raw)] != raw:
            fail("spot %#x: raw binary mismatch" % addr)
    print("spots ok (%d)" % len(SPOT_BYTES))


def check_frames():
    text = subprocess.run(
        ["readelf", "--debug-dump=frames", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    fresh = set()
    for m in re.finditer("pc=([0-9a-f]+)[.][.]([0-9a-f]+)", text):
        fresh.add((int(m.group(1), 16), int(m.group(2), 16)))
    for line in (PACKET / "frames.txt").read_text().splitlines():
        m = re.search("pc=([0-9a-f]+)[.][.]([0-9a-f]+)", line)
        if not m:
            fail("frames.txt line has no pc range: %s" % line)
        pair = (int(m.group(1), 16), int(m.group(2), 16))
        if pair not in fresh:
            fail("FDE %#x..%#x not in a fresh frame dump" % pair)
    print("frames ok")


def check_relocations():
    text = subprocess.run(
        ["readelf", "-r", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    relocs = {}
    for line in text.splitlines():
        m = re.match("[ ]*([0-9a-f]+)[ ]+([0-9a-f]+)[ ]+R_X86_64_([A-Za-z]+)"
                     "(?:[ ]+([0-9a-f]+))?", line)
        if not m or m.group(3) != "RELATIVE" or m.group(4) is None:
            continue
        relocs[int(m.group(1), 16)] = int(m.group(4), 16)
    stored = []
    for line in (PACKET / "relocations.txt").read_text().splitlines():
        if not line.strip():
            continue
        parts = line.split()
        stored.append((int(parts[0], 16), int(parts[3], 16)))
        if relocs.get(int(parts[0], 16)) != int(parts[3], 16):
            fail("relocation %s not in a fresh dump" % line)
    if len(stored) != 89:
        fail("relocation count %d != 89" % len(stored))
    for target, count in EXPECTED_RELATIVE.items():
        got = [o for o, a in relocs.items() if a == target]
        if len(got) != count:
            fail("RELATIVE count for %#x: %d != %d"
                 % (target, len(got), count))
    for target in EXPECTED_CENSUS:
        if target in EXPECTED_RELATIVE:
            continue
        got = [o for o, a in relocs.items() if a == target]
        if got:
            fail("unexpected RELATIVE records for %#x: %s" % (target, got))
    print("relocations ok (%d records)" % len(stored))


def check_literals(segments, data, records):
    for lit in records["literals"]:
        addr = int(lit["address"], 16)
        off = va_to_off(segments, addr)
        if off is None:
            fail("literal %s: no file offset" % lit["address"])
        if "bytes" in lit:
            want = bytes.fromhex(lit["bytes"])
            if data[off:off + len(want)] != want:
                fail("literal bytes mismatch at %s" % lit["address"])
        else:
            want = lit["text"].encode() + b"\x00"
            if data[off:off + len(want)] != want:
                fail("literal text mismatch at %s" % lit["address"])
    print("literals ok (%d)" % len(records["literals"]))


# ----------------------------------------------------------------
# Census re-derivation (imports the packet's census module).
# ----------------------------------------------------------------

def check_census():
    spec = importlib.util.spec_from_file_location(
        "packet_census", PACKET / "census.py")
    census = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(census)
    data = BINARY.read_bytes()
    sites = census.disassembly_sites()
    relocs, _lines = census.relative_records()
    ranges = census.frame_ranges()
    ordered = sorted(ranges)
    starts = [a for a, _b in ordered]
    for target, (want_calls, want_jumps, want_leas) in EXPECTED_CENSUS.items():
        calls, jumps = census.scan(sites, target)
        leas = sites.get(target, ([], [], []))[2]
        if (len(calls), len(jumps), len(leas)) != (want_calls, want_jumps, want_leas):
            fail("census for %#x: calls=%d jumps=%d leas=%d, want %d/%d/%d"
                 % (target, len(calls), len(jumps), len(leas),
                    want_calls, want_jumps, want_leas))
        qw = census.qwords(data, target)
        want_qw = [int(x, 16)
                   for x in EXPECTED_QWORDS.get(target, [])]
        if qw != want_qw:
            fail("qwords for %#x: %s != %s" % (target, qw, want_qw))
        rel = sorted(o for o, a in relocs.items() if a == target)
        want_rel = EXPECTED_RELATIVE.get(target, 0)
        if len(rel) != want_rel:
            fail("RELATIVE count for %#x: %d != %d"
                 % (target, len(rel), want_rel))
    rows = []
    for line in (PACKET / "callers.tsv").read_text().splitlines()[1:]:
        if not line.strip():
            continue
        site, target, caller, kind = line.split("\t")
        rows.append((int(site, 16), int(target, 16), caller, kind))
        want = census.enclosing_fde(ordered, starts, int(site, 16))
        if caller != want:
            fail("callers.tsv caller for %s: %s != %s"
                 % (site, caller, want))
    expect_rows = []
    for target in sorted(EXPECTED_CENSUS):
        calls, jumps = census.scan(sites, target)
        leas = sites.get(target, ([], [], []))[2]
        for site in calls:
            expect_rows.append((site, target, "call"))
        for site in jumps:
            expect_rows.append((site, target, "tail jump"))
        for site in leas:
            expect_rows.append((site, target, "lea"))
    expect_rows.sort()
    got_rows = sorted((s, t, k) for s, t, _c, k in rows)
    if got_rows != expect_rows:
        fail("callers.tsv rows do not match a fresh census run")
    print("census ok (%d rows)" % len(rows))


# ----------------------------------------------------------------
# Semantic-record re-derivation from the excerpts.
# ----------------------------------------------------------------

def check_records(segments, data, records):
    # The records census section must agree with the verify
    # expectations, including the stored-qword file offsets and
    # the RELATIVE record offsets.
    # The "relative" field lists every RELATIVE record in the
    # whole binary whose addend is the target (re-derived from a
    # fresh readelf dump, not from the filtered 89-record
    # relocations.txt, which only covers the vtable groups).
    spec = importlib.util.spec_from_file_location(
        "packet_census_rel", PACKET / "census.py")
    census_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(census_mod)
    full_relocs, _lines = census_mod.relative_records()
    for addr_hex, entry in records["census"].items():
        target = int(addr_hex, 16)
        want_calls, want_jumps, want_leas = EXPECTED_CENSUS[target]
        if (entry["calls"], entry["jumps"], entry["leas"]) != (
                want_calls, want_jumps, want_leas):
            fail("records census for %#x disagrees with verify" % target)
        want_qw = EXPECTED_QWORDS.get(target, [])
        if entry["qwords"] != want_qw:
            fail("records qwords for %#x: %s != %s"
                 % (target, entry["qwords"], want_qw))
        want_rel = ["%#x" % o for o in sorted(
            o for o, a in full_relocs.items() if a == target)]
        if entry["relative"] != want_rel:
            fail("records RELATIVE for %#x: %s != %s"
                 % (target, entry["relative"], want_rel))

    factory = (PACKET / "factory.txt").read_text()
    arena_init = (PACKET / "arena_init.txt").read_text()
    arena_sub = (PACKET / "arena_subinit.txt").read_text()
    owner = (PACKET / "owner_window.txt").read_text()
    noncanon = (PACKET / "owner_noncanon.txt").read_text()
    huge = (PACKET / "huge_align.txt").read_text()
    small = (PACKET / "small_init.txt").read_text()
    fwd20 = (PACKET / "fwd_slot20.txt").read_text()
    fwdrep = (PACKET / "fwd_rep_slot19.txt").read_text()
    stat = (PACKET / "arena_stat.txt").read_text()

    # The factory: 0x58-byte product, the 0x200000000004000c
    # qword, the two slot-3 calls, the 12-write-then-zero loop,
    # the 0xe8 second size, the alloc2 self-links.
    for needle in ("mov    $0x58,%edi",
                   "movabs $0x200000000004000c,%rax",
                   "movl   $0xc,0x58(%rax)",
                   "call   *0x18(%rax)",
                   "movl   $0x1,0x30(%rbx)",
                   "movups %xmm0,0x8(%rax)",
                   "movq   $0x0,(%rdx,%rcx,8)",
                   "call   63f0dd0"):
        if needle not in factory:
            fail("factory line missing: %s" % needle)
    # The arena init: the 0x100000 cap, the 0x20000 cap value,
    # the hardware_concurrency call, the shard zeroing, the
    # sub-init call, the stat shadow copies and the lock byte.
    for needle in ("cmp    $0x100000,%rsi",
                   "mov    $0x20000,%edx",
                   "call   63f13a0",
                   "movb   $0x0,0x28(%rdx)",
                   "call   605dd90",
                   "mov    0x930(%rbx),%rax",
                   "mov    0x940(%rbx),%rax",
                   "mov    0x918(%rbx),%rax",
                   "movb   $0x0,0x950(%rbx)",
                   "call   63f0dc0"):
        if needle not in arena_init:
            fail("arena_init line missing: %s" % needle)
    # The sub-init: the huge-align call, the two block pairs,
    # the 0x800 stat values, the rounding store, the register call.
    for needle in ("call   605cfa0",
                   "movq   $0x8,0x820(%rbx)",
                   "movq   $0x8,0x870(%rbx)",
                   "movq   $0x800,0x8d0(%rbx)",
                   "movq   $0x800,0x8e0(%rbx)",
                   "mov    %r12,0x8d8(%rbx)",
                   "call   605e830",
                   "movups %xmm1,0x828(%rbx)"):
        if needle not in arena_sub:
            fail("arena_subinit line missing: %s" % needle)
    # The owner window: the factory pointer, the GOT gate, the
    # virtual slot-19 call, the +0xa50 store, the holder ctor,
    # the direct factory call, the +0xa58 store, the teardown
    # frees.
    for needle in ("mov    0x2a8(%r13),%rdi",
                   "# 64ed780",
                   "call   *0x98(%rax)",
                   "mov    %rax,0xa50(%rbx)",
                   "call   6064440",
                   "call   6063640",
                   "mov    %rax,0xa58(%rbx)",
                   "call   63f0d80"):
        if needle not in owner:
            fail("owner_window line missing: %s" % needle)
    # The non-canonical branch: the extra r9 argument, the
    # slot-20 call itself, the jump back to the +0xa50 store.
    for needle in ("mov    %r15d,%r9d",
                   "call   *%r10",
                   "jmp    5f10502"):
        if needle not in noncanon:
            fail("owner_noncanon line missing: %s" % needle)
    # The huge-align helper: the 0x1000 bounds and the 16-byte
    # rounding.
    for needle in ("mov    $0x1000,%eax",
                   "cmp    $0x1000,%rdi",
                   "add    $0x7ffff000,%rax",
                   "test   $0xf,%dil",
                   "lea    0x10(%rdi),%rax"):
        if needle not in huge:
            fail("huge_align line missing: %s" % needle)
    # The small init: {ptr, 0, u16 0}.
    for needle in ("mov    %rsi,(%rdi)",
                   "movq   $0x0,0x8(%rdi)",
                   "mov    %ax,0x10(%rdi)"):
        if needle not in small:
            fail("small_init line missing: %s" % needle)
    # The forwarders and the stat getter.
    if "jmp    *0x98(%rax)" not in fwd20:
        fail("fwd_slot20 line missing: jmp *0x98(%rax)")
    if "jmp    *0x90(%rax)" not in fwdrep:
        fail("fwd_rep_slot19 line missing: jmp *0x90(%rax)")
    if "mov    0x870(%rdi),%rax" not in stat:
        fail("arena_stat line missing: mov 0x870(%rdi),%rax")

    # The record key rebuilds from its constant chunk.
    if records["holder"]["record"]["key"] != "SkipListFactoryOptions":
        fail("holder record key mismatch")
    # The product qword rebuilds from the model's constant.
    if records["factory"]["fields"]["+0x10"] != (
            "qword 0x200000000004000c: u16 count 12, u16 4, "
            "u32 0x20000000"):
        fail("factory +0x10 field record mismatch")
    if records["factory"]["alloc2"]["formula"] != (
            "0x18 + 2 * (8 + 8 * count), count = 12"):
        fail("alloc2 size formula mismatch")
    if records["factory"]["alloc2"]["size"] != "0xe8":
        fail("alloc2 size mismatch")

    # The vtable slot tables in the model must match the
    # RELATIVE records stored in relocations.txt.
    sys.path.insert(0, str(ROOT / "tools"))
    import skiplist_rep_factory_115 as model
    stored = {}
    for line in (PACKET / "relocations.txt").read_text().splitlines():
        if not line.strip():
            continue
        parts = line.split()
        stored[int(parts[0], 16)] = int(parts[3], 16)
    for vptr, slots in model.VTABLE_SLOTS.items():
        for off, addend in slots.items():
            if stored.get(vptr + off) != addend:
                fail("vtable slot %#x+%#x: %#x != %#x"
                     % (vptr, off, stored.get(vptr + off, -1), addend))
    total = sum(len(s) for s in model.VTABLE_SLOTS.values())
    if total != 70:
        fail("vtable slot total %d != 70" % total)
    for vptr, ti in model.TYPEINFO_POINTERS.items():
        if stored.get(vptr - 0x08) != ti:
            fail("typeinfo pointer %#x-0x08 != %#x" % (vptr, ti))
    for ti, name_addr in model.TYPEINFO_NAME_POINTERS.items():
        if stored.get(ti + 0x08) != name_addr:
            fail("typeinfo name pointer %#x+0x08 != %#x" % (ti, name_addr))
    if len(stored) != 89:
        fail("relocation record total %d != 89" % len(stored))

    # The typeinfo names demangle to the recorded class names.
    expect = {
        "N7rocksdb12_GLOBAL__N_111SkipListRepE":
            "rocksdb::(anonymous namespace)::SkipListRep",
        "N7rocksdb15SkipListFactoryE": "rocksdb::SkipListFactory",
        "N7rocksdb15ConcurrentArenaE": "rocksdb::ConcurrentArena",
        "N7rocksdb5ArenaE": "rocksdb::Arena",
        "N7rocksdb12ConfigurableE": "rocksdb::Configurable",
        "N7rocksdb9AllocatorE": "rocksdb::Allocator",
        "N7rocksdb11MemTableRepE": "rocksdb::MemTableRep",
        "N7rocksdb18MemTableRepFactoryE": "rocksdb::MemTableRepFactory",
        "N7rocksdb11MemTableRep8IteratorE":
            "rocksdb::MemTableRep::Iterator",
    }
    for lit in records["literals"]:
        name = lit.get("text")
        if name is None or name.lstrip("*") not in expect:
            continue
        mangled = name.lstrip("*")
        out = subprocess.run(["c++filt", "_ZTI" + mangled],
                             capture_output=True, text=True,
                             check=True).stdout.strip()
        if expect[mangled] not in out:
            fail("typeinfo %s demangles to %s" % (name, out))
    print("records ok (factory, arena, owner, vtables, typeinfo)")


def check_model_tests():
    out = subprocess.run(
        [sys.executable, "tests/test_skiplist_rep_factory_115.py"],
        capture_output=True, text=True, cwd=ROOT)
    # 180 checks on 2026-12-23, and 13 for the header charge at 0x605df8d
    # since 07e9696eac. Later additions are welcome, lost checks are not.
    done = re.search(r"^all (\d+) checks passed$", out.stdout, re.M)
    if out.returncode != 0 or done is None or int(done[1]) < 193:
        fail("model tests failed:\n%s\n%s" % (out.stdout, out.stderr))
    print("model tests ok (%s checks)" % done[1])


EXPECTED_FRAMES_EXACT = ['003581a4 0000000000000010 003581a8 FDE cie=00000000 pc=0000000005f04d50..0000000005f04d55', '003581b8 0000000000000010 003581bc FDE cie=00000000 pc=0000000005f04d60..0000000005f04d65', '003581e0 0000000000000010 003581e4 FDE cie=00000000 pc=0000000005f04d80..0000000005f04d8d', '003581f4 0000000000000010 003581f8 FDE cie=00000000 pc=0000000005f04d90..0000000005f04d9d', '00358208 0000000000000010 0035820c FDE cie=00000000 pc=0000000005f04da0..0000000005f04dac', '00367680 0000000000000010 00367684 FDE cie=00000000 pc=000000000605cfa0..000000000605cfd6', '00367818 0000000000000010 0036781c FDE cie=00000000 pc=000000000605e810..000000000605e826', '00745bb4 0000000000000050 00015988 FDE cie=00730230 pc=0000000005f103f0..0000000005f10cf8', '0075a208 000000000000003c 00029fdc FDE cie=00730230 pc=000000000605dd90..000000000605dfcd', '0075a268 0000000000000040 0002a03c FDE cie=00730230 pc=000000000605e010..000000000605e163', '0075a784 0000000000000040 0002a558 FDE cie=00730230 pc=0000000006063640..0000000006063752', '0075a858 000000000000003c 0002a62c FDE cie=00730230 pc=0000000006064440..0000000006064551']

def frames_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'task': 'RE-001', 'node': 115, 'artifact_digest': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'question': 'How does node #115 build the two SkipListRep products at owner+0xa50/+0xa58: which factory routine builds them, how does the owner dispatch between the virtual and the direct call, what does the ConcurrentArena at owner+0xa0 contribute, and what happens to the transient factory holder afterwards?', 'owner': {'function': '0x5f103f0..0x5f10cf8', 'size_bytes': 2312, 'call_sites': ['0x5d8ca47', '0x5ed08ab'], 'callers': ['0x5d8ca00..0x5d8ca6a', '0x5ed01f0..0x5ed2238'], 'note': 'Large constructor-like function; only the 0x5f104cd..0x5f105a0 dispatch window and the 0x5f10c40..0x5f10c53 non-canonical branch are pinned here. Its other phases (the +0xa60.. region init, the 0xc40 array, the shared_ptr installs) are separate work items; its 0x5f0b420 callee is already mapped by merged PR #2124.'}, 'dispatch': {'factory_pointer': '*(r13+0x2a8)', 'slot20_offset': '0xa0', 'canonical_slot20': '0x5f04d90', 'canonical_got': '0x64ed780', 'canonical_path': 'call slot 19 (0x6063640) with (factory, owner, &owner+0xa0, *(r14+0x40), *(r13+0x220)); store result at owner+0xa50', 'noncanonical_path': 'call slot 20 itself with (factory, owner, &owner+0xa0, *(r14+0x40), *(r13+0x220), r9 = owner stack argument) at 0x5f10c40..0x5f10c4e; jump back to the +0xa50 store', 'slot20_forwarder': '0x5f04d90 is endbr64; mov (%rdi),%rax; jmp *0x98(%rax) -- it forwards every argument to slot 19', 'note': "The virtual call resolves to 0x6063640 exactly when the factory vtable is SkipListFactory's (0x64d27b0). The guard pins slot 20 only; a factory whose slot 20 differs takes the custom path."}, 'factory': {'address': '0x6063640', 'slot': 19, 'vtable': '0x64d27b0', 'size': 272, 'product_size': '0x58', 'product_vtable': '0x64d26e8', 'product_typeinfo': '*N7rocksdb12_GLOBAL__N_111SkipListRepE', 'product_typeinfo_demangled': 'rocksdb::(anonymous namespace)::SkipListRep', 'fields': {'+0x00': 'vtable 0x64d26e8', '+0x08': 'arena address (&owner+0xa0)', '+0x10': 'qword 0x200000000004000c: u16 count 12, u16 4, u32 0x20000000', '+0x18': 'arena address (&owner+0xa0)', '+0x20': 'owner', '+0x28': 'first allocation + 0x58', '+0x30': '1 (u32)', '+0x38': 'second allocation', '+0x40': 'owner', '+0x48': 'rcx argument (0 on the direct call, *(r14+0x40) on the virtual call)', '+0x50': 'factory record a (factory+0x20)'}, 'alloc1': {'size': '0x60', 'via': 'arena slot 3', 'init': '12 written at +0x58, then all 12 qwords zeroed (final state all zero; the 12 write is overwritten by the loop)'}, 'alloc2': {'size': '0xe8', 'formula': '0x18 + 2 * (8 + 8 * count), count = 12', 'via': 'arena slot 3', 'init': 'u32 0 at +0x00; +0x08 = self+0x18; +0x10 = self+0x80 (two (count+1)*8 regions)'}, 'count': 12, 'landing_pad': '0x6063746 jumps to 0x6063622, outside this FDE (neighbouring function); not modelled'}, 'holder': {'ctor': '0x6064440', 'size': '0x28', 'transient_a': 0, 'record': {'key': 'SkipListFactoryOptions', 'a': 0, 'b': '0x6505c40'}, 'reshipped_from': 'RE-001-skiplist-holder-115 (#3272), byte-identical, SHA-256 pinned in verify.py', 'teardown': {'vtable_reset': '0x64d3430', 'vtable_reset_typeinfo': 'N7rocksdb12ConfigurableE', 'note': 'The holder vptr is reset to the rocksdb::Configurable vtable (the MemTableRepFactory base-class vtable per the typeinfo chain; the intermediate MemTableRepFactory reset is not observed in this window). Each heap key is freed with len+1 bytes (the 22-char key is heap-allocated); the vector buffer is freed when begin != 0.'}}, 'arena': {'class': 'rocksdb::ConcurrentArena', 'vtable': '0x64cc5d8', 'size': '0x9b0', 'size_source': 'sized deleting dtor 0x5f10d00 (operator delete with 0x9b0), merged PR #2133', 'offset_in_owner': '0xa0', 'init': {'address': '0x605e010', 'block_size': 'rsi/8, capped at 0x20000 when rsi >= 0x100000', 'shard_bits': '3 when s32(hw) <= 8, else smallest ecx >= 4 with s32(1 << (ecx & 31)) >= s32(hw). For s32(hw) > 2**30 the loop never exits and the model raises ValueError.', 'shard_array': '0x40 bytes per shard at +0x48; each shard zeroed at +0x28 (byte), +0x30, +0x38 (qwords)', 'subinit_call': '0x605dd90(arena+0x60, rsi, &owner+0x80, *(r14+0x28))', 'stat_shadow': '+0x930 -> +0x958, +0x940 -> +0x960, +0x918 -> +0x968; +0x950 lock byte = 0', 'note': 'The old shard array at +0x48 is freed via _ZdaPv only if non-null; it was just zeroed, so the free never fires on this path.'}, 'subinit': {'address': '0x605dd90', 'embedded_vtable': '0x64d1fb8', 'embedded_class': 'rocksdb::Arena', 'embedded_offset': '0x60', 'aligned': 'huge_align(rsi) at +0x810 of the sub-object (arena+0x870)', 'pair_a': {'small': '0x40 bytes at +0x818', 'big': '0x200 bytes', 'link': '*(small+24) = big; slots +0x828/+0x830 = {big, big}, +0x838/+0x840 = {big+0x200, small+24}, +0x848/+0x850 = {big, big}, +0x858/+0x860 = {big+0x200, small+24}'}, 'pair_b': {'small': '0x40 bytes at +0x868', 'big': '0x200 bytes', 'link': '*(small+24) = big; slots +0x878/+0x880 = {big, big}, +0x888/+0x890 = {big+0x200, small+24}, +0x898/+0x8a0 = {big, big}, +0x8a8/+0x8b0 = {big+0x200, small+24}'}, 'stats': {'+0x918': 0, '+0x930': '0x800', '+0x940': '0x800', '+0x938': 'round_up(aligned, rcx) when 0 < rcx < aligned, else rcx'}, 'links': {'+0x920': 'arena+0x870 (the aligned-size slot)', '+0x928': 'arena+0x70', '+0x948': 'rdx (&owner+0x80)'}, 'register_call': '0x605e830(rdx, 0x800) when rdx != 0 (conditional +0x800 bump + tail call to 0x606a0c0; role unknown, not shipped)'}, 'header': {'address': '0x605e810', 'offset_in_owner': '0x80', 'layout': '{ptr, 0, u16 0}', 'note': "0x18 bytes; ptr is the owner's r8 argument. Role unknown; the address is kept by the arena at +0x948."}, 'huge_align': {'address': '0x605cfa0', 'rule': '0x1000 when value <= 0x1000, 0x80000000 when value >= 0x80000000, else value rounded up to a 16-byte boundary', 'shared_value': 'owner+0x78 and arena+0x870 both hold huge_align(*(owner+0x18))'}, 'stat_getter': {'address': '0x5f04da0', 'slot': 4, 'returns': '*(arena+0x870) (the aligned block size)'}, 'slot2': {'address': '0x5f11c40', 'merged_pr': 2170, 'note': 'Allocate (no size rounding); cited only'}, 'slot3': {'address': '0x5f117a0', 'merged_pr': 2160, 'note': 'AllocateAligned (rounds size up to 8); cited only'}, 'slow_path': {'address': '0x605d7b0', 'merged_pr': 2150, 'note': 'cited only'}, 'dtors': {'base': '0x5f10180', 'sized': '0x5f10d00', 'member': '0x605cc30', 'merged_pr': 2133, 'note': 'cited only; the sized dtor establishes the 0x9b0 object size'}}, 'vtable_slots': {'0x64d26e8': {'0x00': '0x6063150', '0x08': '0x6065f80', '0x10': '0x6065f60', '0x18': '0x6065ec0', '0x20': '0x6065fa0', '0x28': '0x6066680', '0x30': '0x6066710', '0x38': '0x6066670', '0x40': '0x6066660', '0x48': '0x6064930', '0x50': '0x5f04d50', '0x58': '0x5f04d60', '0x60': '0x6065040', '0x68': '0x60646d0', '0x70': '0x6066f20', '0x78': '0x6062fb0', '0x80': '0x6062fc0', '0x88': '0x6063010', '0x90': '0x6063070', '0x98': '0x5f04d80', '0xa0': '0x5e572d0', '0xa8': '0x5d483f0', '0xb0': '0x5f05db0'}, '0x64d27b0': {'0x00': '0x60633a0', '0x08': '0x6063430', '0x10': '0x609d760', '0x18': '0x609dc40', '0x20': '0x5d32560', '0x28': '0x6095e70', '0x30': '0x6096790', '0x38': '0x5d2e090', '0x40': '0x60956f0', '0x48': '0x609d0e0', '0x50': '0x60986b0', '0x58': '0x6095710', '0x60': '0x609de80', '0x68': '0x609d980', '0x70': '0x6062f70', '0x78': '0x6063970', '0x80': '0x5d2e770', '0x88': '0x5d2ca00', '0x90': '0x6062f80', '0x98': '0x6063640', '0xa0': '0x5f04d90', '0xa8': '0x6062f90', '0xb0': '0x6062fa0'}, '0x64cc5d8': {'0x00': '0x5f10180', '0x08': '0x5f10d00', '0x10': '0x5f11c40', '0x18': '0x5f117a0', '0x20': '0x5f04da0'}, '0x64d1fb8': {'0x00': '0x605cc30', '0x08': '0x605cf80', '0x10': '0x605d930', '0x18': '0x605d7b0', '0x20': '0x605cc20'}, '0x64d3430': {'0x00': '0x60957a0', '0x08': '0x6095830', '0x10': '0x6099030', '0x18': '0x60996a0', '0x20': '0x5d32560', '0x28': '0x6095e70', '0x30': '0x6096790', '0x38': '0x60958c0', '0x40': '0x60956f0', '0x48': '0x609d0e0', '0x50': '0x60986b0', '0x58': '0x6095710', '0x60': '0x60985e0', '0x68': '0x6095a60'}}, 'typeinfo': {'0x64d26e8': {'typeinfo': '0x64d25f0', 'name': '*N7rocksdb12_GLOBAL__N_111SkipListRepE', 'name_address': '0x975200', 'base': '0x64cc530', 'demangled': 'rocksdb::(anonymous namespace)::SkipListRep'}, '0x64d27b0': {'typeinfo': '0x64d25a8', 'name': 'N7rocksdb15SkipListFactoryE', 'name_address': '0x975160', 'base': '0x64d1ff0', 'demangled': 'rocksdb::SkipListFactory'}, '0x64cc5d8': {'typeinfo': '0x64cc550', 'name': 'N7rocksdb15ConcurrentArenaE', 'name_address': '0x970910', 'base': '0x64cc540', 'demangled': 'rocksdb::ConcurrentArena'}, '0x64d1fb8': {'typeinfo': '0x64d1f90', 'name': 'N7rocksdb5ArenaE', 'name_address': '0x974e90', 'base': '0x64cc540', 'demangled': 'rocksdb::Arena'}, '0x64d3430': {'typeinfo': '0x64d3410', 'name': 'N7rocksdb12ConfigurableE', 'name_address': '0x977320', 'base': None, 'demangled': 'rocksdb::Configurable'}}, 'typeinfo_names': {'0x64cc540': {'name': 'N7rocksdb9AllocatorE', 'name_address': '0x9708f0', 'demangled': 'rocksdb::Allocator'}, '0x64cc530': {'name': 'N7rocksdb11MemTableRepE', 'name_address': '0x9708d0', 'demangled': 'rocksdb::MemTableRep'}, '0x64d1ff0': {'name': 'N7rocksdb18MemTableRepFactoryE', 'name_address': '0x974ef0', 'demangled': 'rocksdb::MemTableRepFactory'}, '0x64d1fe0': {'name': 'N7rocksdb11MemTableRep8IteratorE', 'name_address': '0x974ec0', 'demangled': 'rocksdb::MemTableRep::Iterator'}}, 'forwarders': {'0x5f04d90': {'slot': 'SkipListFactory slot 20', 'forwards_to': 'slot 19 (0x6063640)', 'also_installed': ['0x64d22d0', '0x64d2590', '0x64d2aa8', '0x64ed780']}, '0x5f04d80': {'slot': 'SkipListRep slot 19', 'forwards_to': 'slot 18 (0x6063070)', 'also_installed': ['0x64d2970', '0x64ed778']}, '0x5f04d50': {'slot': 'SkipListRep slot 10', 'body': 'endbr64; ret (no-op)', 'also_installed': ['0x64d21b8', '0x64d2478', '0x64ed768']}, '0x5f04d60': {'slot': 'SkipListRep slot 11', 'body': 'endbr64; ret (no-op)', 'also_installed': ['0x64d21c0', '0x64d2480', '0x64d2930', '0x64ed770']}}, 'literals': [{'address': '0x975200', 'note': "SkipListRep typeinfo name as stored, with a leading '*' byte", 'text': '*N7rocksdb12_GLOBAL__N_111SkipListRepE'}, {'address': '0x975160', 'note': 'SkipListFactory typeinfo name', 'text': 'N7rocksdb15SkipListFactoryE'}, {'address': '0x970910', 'note': 'ConcurrentArena typeinfo name', 'text': 'N7rocksdb15ConcurrentArenaE'}, {'address': '0x974e90', 'note': 'Arena typeinfo name', 'text': 'N7rocksdb5ArenaE'}, {'address': '0x977320', 'note': 'Configurable typeinfo name', 'text': 'N7rocksdb12ConfigurableE'}, {'address': '0x9708f0', 'note': 'Allocator typeinfo name', 'text': 'N7rocksdb9AllocatorE'}, {'address': '0x9708d0', 'note': 'MemTableRep typeinfo name', 'text': 'N7rocksdb11MemTableRepE'}, {'address': '0x974ef0', 'note': 'MemTableRepFactory typeinfo name', 'text': 'N7rocksdb18MemTableRepFactoryE'}, {'address': '0x974ec0', 'note': 'MemTableRep::Iterator typeinfo name', 'text': 'N7rocksdb11MemTableRep8IteratorE'}, {'address': '0x452f70', 'note': 'first 16 bytes of the SkipListFactory record key, loaded by movdqa in the holder ctor', 'bytes': '536b69704c697374466163746f72794f'}], 'census': {'0x5f04d50': {'calls': 0, 'jumps': 0, 'leas': 0, 'qwords': ['0x11ac40', '0x11b3c0', '0x11bb40', '0x15dbd0'], 'relative': ['0x64d21b8', '0x64d2478', '0x64d2738', '0x64ed768']}, '0x5f04d60': {'calls': 0, 'jumps': 0, 'leas': 0, 'qwords': ['0x11ac58', '0x11b3d8', '0x11bb58', '0x11c098', '0x15dbe8'], 'relative': ['0x64d21c0', '0x64d2480', '0x64d2740', '0x64d2930', '0x64ed770']}, '0x5f04d80': {'calls': 0, 'jumps': 0, 'leas': 0, 'qwords': ['0x11bc18', '0x11c158', '0x15dc00'], 'relative': ['0x64d2780', '0x64d2970', '0x64ed778']}, '0x5f04d90': {'calls': 0, 'jumps': 0, 'leas': 0, 'qwords': ['0x11af70', '0x11b6f0', '0x11be70', '0x11c4d0', '0x15dc18'], 'relative': ['0x64d22d0', '0x64d2590', '0x64d2850', '0x64d2aa8', '0x64ed780']}, '0x5f04da0': {'calls': 0, 'jumps': 0, 'leas': 0, 'qwords': ['0x10bf28'], 'relative': ['0x64cc5f8']}, '0x5f10180': {'calls': 1, 'jumps': 0, 'leas': 0, 'qwords': ['0x10bec8'], 'relative': ['0x64cc5d8'], 'call_sites': ['0x5f10276']}, '0x5f103f0': {'calls': 2, 'jumps': 0, 'leas': 0, 'qwords': [], 'relative': [], 'call_sites': ['0x5d8ca47', '0x5ed08ab']}, '0x5f10d00': {'calls': 0, 'jumps': 0, 'leas': 0, 'qwords': ['0x10bee0'], 'relative': ['0x64cc5e0']}, '0x5f117a0': {'calls': 0, 'jumps': 0, 'leas': 0, 'qwords': ['0x10bf10'], 'relative': ['0x64cc5f0']}, '0x5f11c40': {'calls': 0, 'jumps': 0, 'leas': 0, 'qwords': ['0x10bef8'], 'relative': ['0x64cc5e8']}, '0x605cc30': {'calls': 37, 'jumps': 2, 'leas': 0, 'qwords': ['0x11a730'], 'relative': ['0x64d1fb8'], 'call_sites': ['0x5d9817d', '0x5d98aab', '0x5da8666', '0x5da9fbc', '0x5dcb890', '0x5dcb9cc', '0x5dcd577', '0x5dcd7a5', '0x5dcd815', '0x5dcd9da', '0x5dcdce2', '0x5df0067', '0x5df0b3b', '0x5df394a', '0x5df67d5', '0x5e66410', '0x5e67d8f', '0x5ec8ec4', '0x5ec946c', '0x5ed00f0', '0x5ed17bd', '0x5ed2259', '0x5ed371f', '0x5ee0f30', '0x5ee12a7', '0x5f1019b', '0x5f10d1b', '0x5f1148e', '0x5f93a23', '0x5f94239', '0x5f99994', '0x5f99fed', '0x605cf88', '0x612c55b', '0x612c8bf', '0x618fd32', '0x61a3da4'], 'jump_sites': ['0x5defd7d', '0x6192340']}, '0x605cfa0': {'calls': 2, 'jumps': 0, 'leas': 0, 'qwords': [], 'relative': [], 'call_sites': ['0x5f10471', '0x605ddb8']}, '0x605d7b0': {'calls': 8, 'jumps': 0, 'leas': 0, 'qwords': ['0x11a778'], 'relative': ['0x64d1fd0'], 'call_sites': ['0x5dcd2f9', '0x5f11864', '0x5f11a55', '0x5f11b63', '0x5f11f0e', '0x5f9a0d4', '0x605c97b', '0x612c72e']}, '0x605dd90': {'calls': 19, 'jumps': 0, 'leas': 0, 'qwords': [], 'relative': [], 'call_sites': ['0x5d98293', '0x5da93ea', '0x5dcd63d', '0x5dcd9eb', '0x5dcdcf3', '0x5e66a02', '0x5ec8ff1', '0x5ed03b2', '0x5ed2828', '0x5ee11fc', '0x5f943c5', '0x5f99a91', '0x605c5bd', '0x605e0f4', '0x605ff06', '0x6062269', '0x612c637', '0x618ff6c', '0x619fd8e']}, '0x605e010': {'calls': 1, 'jumps': 0, 'leas': 0, 'qwords': [], 'relative': [], 'call_sites': ['0x5f104c8']}, '0x605e170': {'calls': 2, 'jumps': 0, 'leas': 0, 'qwords': [], 'relative': [], 'call_sites': ['0x5f11931', '0x5f11cf7']}, '0x605e810': {'calls': 1, 'jumps': 0, 'leas': 0, 'qwords': [], 'relative': [], 'call_sites': ['0x5f1048c']}, '0x6063640': {'calls': 1, 'jumps': 0, 'leas': 0, 'qwords': ['0x11be58'], 'relative': ['0x64d2848'], 'call_sites': ['0x5f10530']}, '0x6064440': {'calls': 5, 'jumps': 0, 'leas': 0, 'qwords': [], 'relative': [], 'call_sites': ['0x5d94ce8', '0x5f10517', '0x60b3dd2', '0x6193685', '0x619371a']}, '0x63f0a50': {'calls': 61130, 'jumps': 0, 'leas': 0, 'qwords': [], 'relative': []}, '0x63f0a60': {'calls': 1530, 'jumps': 1, 'leas': 0, 'qwords': [], 'relative': [], 'jump_sites': ['0x620c554']}, '0x63f0a80': {'calls': 287, 'jumps': 0, 'leas': 0, 'qwords': [], 'relative': []}, '0x63f0aa0': {'calls': 652, 'jumps': 0, 'leas': 0, 'qwords': [], 'relative': []}, '0x63f0b20': {'calls': 11, 'jumps': 0, 'leas': 0, 'qwords': [], 'relative': []}, '0x63f0d70': {'calls': 6391, 'jumps': 0, 'leas': 0, 'qwords': [], 'relative': []}, '0x63f0d80': {'calls': 11706, 'jumps': 898, 'leas': 0, 'qwords': [], 'relative': [], 'jump_sites': ['0x5d2db29', '0x5d2db39', '0x5d2db49', '0x5d2db59', '0x5d2db69', '0x5d2db79', '0x5d2db89', '0x5d343a3', '0x5d343bb', '0x5d343df', '0x5d347ff', '0x5d34d4d', '0x5d34dae', '0x5d34de5', '0x5d35038', '0x5d35174', '0x5d3549a', '0x5d3595a', '0x5d359be', '0x5d35a83', '0x5d35baa', '0x5d35be6', '0x5d35c8a', '0x5d35d0a', '0x5d35d46', '0x5d35fff', '0x5d36036', '0x5d360b6', '0x5d360f6', '0x5d361c1', '0x5d3a92b', '0x5d3aa69', '0x5d3aa79', '0x5d3ad29', '0x5d3ad39', '0x5d3c85a', '0x5d3cdad', '0x5d3ddfd', '0x5d3df06', '0x5d3f93d', '0x5d4059d', '0x5d41fdb', '0x5d42378', '0x5d43e44', '0x5d442b6', '0x5d442d6', '0x5d44306', '0x5d44aeb', '0x5d45119', '0x5d4514e', '0x5d4532b', '0x5d461eb', '0x5d46414', '0x5d486c9', '0x5d486d9', '0x5d486e9', '0x5d486f9', '0x5d48794', '0x5d48812', '0x5d49269', '0x5d492e9', '0x5d49efe', '0x5d4b60d', '0x5d4cfb6', '0x5d503eb', '0x5d5072e', '0x5d507b4', '0x5d50916', '0x5d51163', '0x5d5159a', '0x5d51974', '0x5d54bef', '0x5d54f54', '0x5d550b9', '0x5d55380', '0x5d55a11', '0x5d57336', '0x5d57756', '0x5d58efa', '0x5d58f9a', '0x5d59007', '0x5d59077', '0x5d5915a', '0x5d59366', '0x5d594b2', '0x5d594f6', '0x5d596bd', '0x5d59767', '0x5d59817', '0x5d5a0c2', '0x5d5a257', '0x5d5a2c7', '0x5d5a337', '0x5d5a5ac', '0x5d5a707', '0x5d5a7d1', '0x5d5a847', '0x5d5a8b7', '0x5d5a927', '0x5d5a9b7', '0x5d5af86', '0x5d5b067', '0x5d5b096', '0x5d5b0c6', '0x5d5b4a5', '0x5d5b4db', '0x5d5bc06', '0x5d5bcad', '0x5d5bdd6', '0x5d5be26', '0x5d5e594', '0x5d5e846', '0x5d5fb08', '0x5d5ffda', '0x5d60186', '0x5d65250', '0x5d65476', '0x5d6556b', '0x5d76952', '0x5d89779', '0x5d89789', '0x5d89799', '0x5d897a9', '0x5d897b9', '0x5d897c9', '0x5d898f4', '0x5d89ab9', '0x5d89ac9', '0x5d89fe7', '0x5d8a24d', '0x5d8b3b9', '0x5d8ba1e', '0x5d8d54d', '0x5d8d6b0', '0x5d8d6c7', '0x5d8d746', '0x5d8d767', '0x5d8d809', '0x5d8f55a', '0x5d8f5ff', '0x5d8f6ef', '0x5d8f7bb', '0x5d8f897', '0x5d914da', '0x5d94586', '0x5d945f7', '0x5d9da3b', '0x5d9dcd6', '0x5da4939', '0x5da76ab', '0x5daaff9', '0x5dab009', '0x5dab1d0', '0x5dab26e', '0x5dab2b0', '0x5dadac7', '0x5daf76b', '0x5db2104', '0x5db5810', '0x5db6919', '0x5db6929', '0x5db6939', '0x5db6999', '0x5db821e', '0x5db91b7', '0x5db92e7', '0x5db9417', '0x5db9547', '0x5db9677', '0x5db97a7', '0x5db9cd6', '0x5db9ed6', '0x5dba0d6', '0x5dba2d6', '0x5dba4d6', '0x5dba6d6', '0x5dbd804', '0x5dbea76', '0x5dc2474', '0x5dc2622', '0x5dc263a', '0x5dc90d4', '0x5dcd1f6', '0x5dcd83a', '0x5dce41b', '0x5dd3c13', '0x5dd3eee', '0x5dd440d', '0x5dd4913', '0x5dd5717', '0x5dd7976', '0x5dd8853', '0x5dd8993', '0x5dd8aa2', '0x5dd8aee', '0x5dd8d41', '0x5dd8dcb', '0x5dd8e3a', '0x5dd9046', '0x5dd91b6', '0x5dd9236', '0x5dd9d67', '0x5dda3c6', '0x5dda401', '0x5dda4cc', '0x5dda6fb', '0x5df6da2', '0x5df6e3f', '0x5df7729', '0x5df775e', '0x5df77b9', '0x5df7924', '0x5df7970', '0x5df7d79', '0x5df83d4', '0x5df918d', '0x5df987e', '0x5df9b90', '0x5dfbd52', '0x5dfd9f0', '0x5dfdff4', '0x5dfebf7', '0x5dfee96', '0x5e01a3a', '0x5e03cb2', '0x5e18c7b', '0x5e1995d', '0x5e1b4b4', '0x5e1b5be', '0x5e26d54', '0x5e27b49', '0x5e27bd9', '0x5e2a0d6', '0x5e2a61b', '0x5e2a97b', '0x5e2b28b', '0x5e3156d', '0x5e33e61', '0x5e33fdc', '0x5e3560d', '0x5e357d1', '0x5e39081', '0x5e4bda4', '0x5e4be47', '0x5e4c467', '0x5e4c50b', '0x5e574b9', '0x5e574c9', '0x5e574d9', '0x5e574e9', '0x5e5751e', '0x5e5755f', '0x5e575b0', '0x5e59c16', '0x5e5b345', '0x5e5b407', '0x5e5b577', '0x5e5b60f', '0x5e5b939', '0x5e5ba47', '0x5e7bac4', '0x5e7bb5a', '0x5e7bba1', '0x5e7de07', '0x5e7dec4', '0x5e89097', '0x5eab2a4', '0x5eaea89', '0x5eaea99', '0x5eaeb18', '0x5eaebc6', '0x5eafc21', '0x5eafc85', '0x5eafd0b', '0x5eb08d8', '0x5eb1028', '0x5eba96e', '0x5eca56d', '0x5ecd97c', '0x5ecd9c6', '0x5eced0e', '0x5ed8f48', '0x5edc3e1', '0x5ee13a6', '0x5eeb2d9', '0x5eeb799', '0x5eec407', '0x5eec663', '0x5ef2698', '0x5ef2856', '0x5ef2b77', '0x5f01518', '0x5f038f6', '0x5f03a38', '0x5f04ac4', '0x5f04e49', '0x5f04e59', '0x5f04e69', '0x5f04f69', '0x5f04f79', '0x5f05933', '0x5f062a5', '0x5f07023', '0x5f07151', '0x5f0a69b', '0x5f0b175', '0x5f10d37', '0x5f125cd', '0x5f13de6', '0x5f13f68', '0x5f195f9', '0x5f19b87', '0x5f1f9e4', '0x5f20dc1', '0x5f236c9', '0x5f239a9', '0x5f23dfd', '0x5f240ed', '0x5f258fa', '0x5f26970', '0x5f26ef6', '0x5f27ac0', '0x5f2f33e', '0x5f32c6b', '0x5f3cb5f', '0x5f3dcb4', '0x5f444fe', '0x5f44ed9', '0x5f44ee9', '0x5f44ef9', '0x5f44f69', '0x5f451fe', '0x5f46137', '0x5f46378', '0x5f46752', '0x5f46e0b', '0x5f46eda', '0x5f477d7', '0x5f47f7a', '0x5f4892d', '0x5f48b46', '0x5f612c9', '0x5f612d9', '0x5f612e9', '0x5f614a4', '0x5f614e9', '0x5f6230c', '0x5f62d06', '0x5f68daf', '0x5f68ddf', '0x5f6bf25', '0x5f701db', '0x5f722d6', '0x5f72336', '0x5f728ca', '0x5f72de6', '0x5f7307b', '0x5f7448b', '0x5f745b7', '0x5f74667', '0x5f74988', '0x5f78016', '0x5f7c386', '0x5f7d37d', '0x5f8526b', '0x5f93ab6', '0x5f9f9c6', '0x5f9fb31', '0x5fa2141', '0x5fa9489', '0x5fa94d0', '0x5faae3f', '0x5faaf8c', '0x5fb14c4', '0x5fb18db', '0x5fb1a4c', '0x5fb1bfe', '0x5fb68d0', '0x5fb6900', '0x5fb732c', '0x5fb73ea', '0x5fb742e', '0x5fb7fa8', '0x5fb7fd6', '0x5fb993d', '0x5fbd855', '0x5fc9496', '0x5fc94d6', '0x5fc9516', '0x5fcc809', '0x5fcc819', '0x5fcc829', '0x5fcc839', '0x5fcc849', '0x5fcd429', '0x5fcd835', '0x5fcd885', '0x5fcf561', '0x5fcffd4', '0x5fd551a', '0x5fd554a', '0x5fd5b32', '0x5fd5b72', '0x5fd5bb2', '0x5fd7553', '0x5fe1159', '0x5fe1169', '0x5fe1179', '0x5fe1599', '0x5fe183b', '0x5fe18cb', '0x5fe1968', '0x5fe1a6d', '0x5fe1cb5', '0x5fe1f13', '0x5fe1f51', '0x5fe1fae', '0x5fe2004', '0x5fe2dbc', '0x5fe5879', '0x5fe5889', '0x5fe5955', '0x5fe711b', '0x5fe741b', '0x5feed83', '0x5fefcc9', '0x5fefcd9', '0x5fefce9', '0x5fefcf9', '0x5fefd09', '0x5fefd19', '0x5fefd29', '0x5fefd39', '0x5fefd49', '0x5fefd59', '0x5ff0055', '0x5ff00a5', '0x5ff019b', '0x5ff022b', '0x5ff02c8', '0x5ff05f8', '0x5ff2103', '0x5ff2230', '0x5ff2f83', '0x5ff309d', '0x5ff313e', '0x5ff31a7', '0x5ff325e', '0x5ff35e6', '0x5ff3696', '0x5ff3746', '0x5ff37f6', '0x5ff7947', '0x5ffbfe9', '0x5ffc030', '0x5ffc229', '0x5ffc64d', '0x5ffc7ad', '0x600716e', '0x60071ae', '0x600a6e5', '0x6016b8a', '0x6016c6a', '0x6016e7b', '0x6017346', '0x60176f4', '0x6017726', '0x601776b', '0x60177a6', '0x60178c5', '0x6017926', '0x6023bd1', '0x6023cc6', '0x6023d31', '0x6023e26', '0x6023e91', '0x6023f86', '0x6023ff1', '0x60240e6', '0x60243d8', '0x6025a59', '0x6025a69', '0x6025a79', '0x6025a89', '0x6025a99', '0x6025b89', '0x6025b99', '0x6026a9d', '0x6026eef', '0x6026f8f', '0x602702f', '0x60270cf', '0x6027126', '0x60271c6', '0x6027266', '0x6027306', '0x6028d06', '0x60290c9', '0x60291cb', '0x60292eb', '0x60295c6', '0x60296e6', '0x6029b4c', '0x6029ba1', '0x602eb54', '0x6032231', '0x6035276', '0x604337f', '0x60486b8', '0x6049a04', '0x604a846', '0x6055269', '0x6055279', '0x6057d16', '0x6057d4f', '0x605c569', '0x605ced6', '0x605cf96', '0x605dab9', '0x605dc69', '0x605ea69', '0x605ea8c', '0x605eace', '0x605ef4b', '0x605efe8', '0x605f04a', '0x605f0b7', '0x60617d9', '0x6061c1b', '0x6061cb8', '0x6061e0d', '0x6061e7d', '0x6063019', '0x606340b', '0x60634a8', '0x6063866', '0x60638a6', '0x60638f5', '0x6063935', '0x6067539', '0x6067549', '0x60676db', '0x606775b', '0x60677f8', '0x6067c99', '0x6067e09', '0x6069da9', '0x6069db9', '0x606af86', '0x606c676', '0x606c9ed', '0x606e2e6', '0x606fb69', '0x606fb79', '0x606fb89', '0x606fb99', '0x606fde5', '0x606fe4b', '0x606fecb', '0x6070fe3', '0x6071056', '0x6071092', '0x60710e2', '0x607843d', '0x60788db', '0x607c22d', '0x608106f', '0x608138c', '0x60814f9', '0x6081676', '0x6093129', '0x6093139', '0x6093225', '0x609329b', '0x6093338', '0x6093496', '0x609580b', '0x60958a8', '0x6099777', '0x609bab1', '0x609fddb', '0x609fe78', '0x609ff27', '0x609ffd7', '0x60a0087', '0x60a0137', '0x60a34aa', '0x60a38cf', '0x60a6927', '0x60a69d7', '0x60a6a87', '0x60a6b37', '0x60b1e49', '0x60b1e59', '0x60b1e69', '0x60b1e79', '0x60b1e89', '0x60b1e99', '0x60b2481', '0x60b27fe', '0x60b2b86', '0x60b7fc7', '0x60b8077', '0x60b8127', '0x60b81d7', '0x60b8287', '0x60b8337', '0x60b83e7', '0x60b8497', '0x60c09a7', '0x60c0a57', '0x60c0b07', '0x60c0bb7', '0x60c0c67', '0x60c0d17', '0x60c0dc7', '0x60c0e77', '0x60c8aad', '0x60cc088', '0x60d6539', '0x60d6549', '0x60d6559', '0x60d7359', '0x60d7617', '0x60d76c7', '0x60d7777', '0x60d7827', '0x60d78d7', '0x60dc307', '0x60dc3b7', '0x60dc467', '0x60dc517', '0x60dc5c7', '0x60e2079', '0x60e2089', '0x60e2120', '0x60e2170', '0x60e2369', '0x60e29cb', '0x60e2a68', '0x60e2d96', '0x60e2e03', '0x60e55a8', '0x60e6262', '0x60e88dd', '0x60e8906', '0x60e8a8a', '0x60ebbe5', '0x60ebcb7', '0x60ec2ba', '0x60eccf3', '0x60f2fb9', '0x60f3f26', '0x60f419e', '0x60f45ea', '0x60f4c27', '0x60fcc59', '0x60fcc7b', '0x60fccab', '0x60fccdb', '0x60fcd0b', '0x60fcd3b', '0x60fcd6b', '0x60fdb27', '0x60fdf90', '0x60fe0da', '0x60fee0b', '0x6102d66', '0x6102dca', '0x6102dfe', '0x6104738', '0x6105ade', '0x61064db', '0x6106733', '0x6106786', '0x610682f', '0x610685e', '0x6106c7e', '0x6106e5e', '0x610703e', '0x610721e', '0x61241f4', '0x6129110', '0x61291a6', '0x612a865', '0x612a8fc', '0x612a99c', '0x612aa3c', '0x612aadc', '0x612ab81', '0x612ac53', '0x612b941', '0x612c046', '0x612cdbe', '0x612d549', '0x612d559', '0x612d569', '0x612d579', '0x612d589', '0x612d599', '0x612d5a9', '0x612d9f9', '0x612ded9', '0x612df10', '0x612dff1', '0x612e055', '0x6131fcb', '0x6132054', '0x61320a4', '0x61320f4', '0x6132144', '0x6132194', '0x61321e4', '0x61328b7', '0x6133707', '0x6134389', '0x613ba59', '0x613ba69', '0x613ba79', '0x613ba89', '0x613bbd5', '0x613bc4b', '0x613bcdb', '0x613bd78', '0x613be08', '0x613e1a0', '0x613e260', '0x613e2f6', '0x613e98f', '0x61422ef', '0x6142549', '0x614268f', '0x6143f95', '0x61440d2', '0x6144276', '0x6144433', '0x6144606', '0x6145cdc', '0x6148ba6', '0x6148ddc', '0x6148f84', '0x614af7a', '0x614e3ec', '0x614e594', '0x6151d8c', '0x615af5b', '0x615aff8', '0x615b418', '0x615b79b', '0x615dbbf', '0x615df0c', '0x6164668', '0x6171e00', '0x6171e50', '0x6171ea0', '0x6172818', '0x617310a', '0x6173739', '0x617396d', '0x61739d6', '0x6173a06', '0x6175e1b', '0x617e290', '0x617e31b', '0x617e356', '0x617e386', '0x6185267', '0x618d4cf', '0x6192596', '0x6192b45', '0x6192c8b', '0x6192d28', '0x619bf86', '0x61a40c6', '0x61a51c5', '0x61adc5f', '0x61ae089', '0x61ae81e', '0x61aec77', '0x61b3776', '0x61b75b2', '0x61b75e6', '0x61b7656', '0x61b76c6', '0x61b7946', '0x61b7c57', '0x61b7c86', '0x61ba71d', '0x61ba856', '0x61ba8e6', '0x61ba966', '0x61baa36', '0x61bb06e', '0x61bd162', '0x61bd1d4', '0x61bdbe5', '0x61bdf4b', '0x61bdfdb', '0x61be078', '0x61be108', '0x61be20c', '0x61be31f', '0x61be44a', '0x61be4eb', '0x61be57b', '0x61be626', '0x61be6c6', '0x61be7bf', '0x61c1dd9', '0x61c4c47', '0x61c5ae6', '0x61c6589', '0x61c6599', '0x61c65e5', '0x61c665b', '0x61c66f8', '0x61c6799', '0x61c6849', '0x61c6906', '0x61c69b6', '0x61cd169', '0x61cd179', '0x61cd189', '0x61cd199', '0x61cd2d5', '0x61cd3db', '0x61cd478', '0x61cd4ba', '0x61cd509', '0x61d29c6', '0x61d3d24', '0x61d40fd', '0x61d4321', '0x61d43e6', '0x61dfca9', '0x61e7d99', '0x61e7da9', '0x61e7e45', '0x61ec458', '0x61ec4db', '0x61ec59e', '0x61ec5de', '0x61ed4a1', '0x61ed57e', '0x61ed70e', '0x61edc9b', '0x61f04db', '0x61f0799', '0x61f07a9', '0x61f09d5', '0x61f4a28', '0x61f4cdb', '0x61f4e98', '0x61f4f1b', '0x61f4fab', '0x61f5048', '0x61f50fb', '0x61f5198', '0x61f6e29', '0x61f6ee6', '0x61f75b9', '0x61f7676', '0x61f7b08', '0x61f7b8b', '0x61f7d78', '0x61f7dfb', '0x61f8149', '0x61f8179', '0x61f892d', '0x61f8a8b', '0x61f8aeb', '0x61f9d09', '0x61f9d19', '0x61f9d29', '0x61f9e35', '0x61f9f7b', '0x61fa018', '0x61fa236', '0x61fde66', '0x61fe90e', '0x61fec0b', '0x6200669', '0x6200b39', '0x6200b49', '0x6200b59', '0x6200b69', '0x6201285', '0x620197b', '0x6201a2e', '0x6202872', '0x6203b53', '0x6203c03', '0x6203cbe', '0x6203d6e', '0x6205506', '0x6208e9d', '0x620a5ae', '0x620a632']}, '0x63f0db0': {'calls': 5778, 'jumps': 2, 'leas': 0, 'qwords': [], 'relative': [], 'jump_sites': ['0x5d9055e', '0x5fd72ca']}, '0x63f0dc0': {'calls': 6140, 'jumps': 65, 'leas': 0, 'qwords': [], 'relative': [], 'jump_sites': ['0x5d3b695', '0x5d3bc4e', '0x5d49b70', '0x5d4cf29', '0x5d509e9', '0x5d51e58', '0x5d55954', '0x5d89b80', '0x5db070e', '0x5dd3d70', '0x5df8090', '0x5dfee5a', '0x5e0619e', '0x5e19600', '0x5e30d70', '0x5e33f7e', '0x5e49970', '0x5e57b40', '0x5e7b4d0', '0x5e85f00', '0x5e9abd0', '0x5ebada0', '0x5ef39ed', '0x5f01ec4', '0x5f05370', '0x5f101aa', '0x5f180b0', '0x5f45070', '0x5f61541', '0x5f61f87', '0x5f62090', '0x5f72db2', '0x5f9cfc0', '0x5fb7210', '0x5fd57f0', '0x5fede9c', '0x5fefe77', '0x5fefef0', '0x5ff22fa', '0x6025c2a', '0x6027dcd', '0x6034688', '0x605ab9f', '0x60b7b20', '0x60c8860', '0x60e22f8', '0x60e5c18', '0x60e6ef8', '0x60f4961', '0x60fd018', '0x60fd090', '0x612bac2', '0x612dec0', '0x6142392', '0x614855c', '0x6167cca', '0x6182a8e', '0x6182b00', '0x619be9c', '0x61a3f8e', '0x61ba6db', '0x61ba939', '0x61baa07', '0x61cf704', '0x61fdfdb']}, '0x63f0dd0': {'calls': 1935, 'jumps': 0, 'leas': 0, 'qwords': [], 'relative': []}, '0x63f0de0': {'calls': 1380, 'jumps': 0, 'leas': 0, 'qwords': [], 'relative': []}, '0x63f0e10': {'calls': 1069, 'jumps': 0, 'leas': 0, 'qwords': [], 'relative': []}, '0x63f0e30': {'calls': 201, 'jumps': 0, 'leas': 0, 'qwords': [], 'relative': []}, '0x63f0f00': {'calls': 442, 'jumps': 2, 'leas': 0, 'qwords': [], 'relative': [], 'jump_sites': ['0x5d995cb', '0x5f78629']}, '0x63f0f90': {'calls': 277, 'jumps': 0, 'leas': 0, 'qwords': [], 'relative': []}, '0x63f0fa0': {'calls': 38, 'jumps': 0, 'leas': 0, 'qwords': [], 'relative': []}, '0x63f1040': {'calls': 100, 'jumps': 0, 'leas': 0, 'qwords': [], 'relative': []}, '0x63f13a0': {'calls': 4, 'jumps': 0, 'leas': 0, 'qwords': [], 'relative': []}, '0x63f13b0': {'calls': 2, 'jumps': 0, 'leas': 0, 'qwords': [], 'relative': []}}, 'merged_ground': {'0x5f11c40': 2170, '0x5f117a0': 2160, '0x605d7b0': 2150, '0x5f10180': 2133, '0x5f10d00': 2133, '0x605cc30': 2133, '0x5f0b420': 2124}, 'out_of_scope': ["The owner function's other phases (+0xa60.. region init, the 0xc40 0x38-byte element array, the shared_ptr installs at +0xc58..) -- separate work items", 'The two owner callers (0x5d8ca00..0x5d8ca6a, 0x5ed01f0..0x5ed2238) -- roles not traced', "The +0x80 header's role and the 0x605e830 register helper -- observed only, not modelled", 'The shard-refill routine 0x605e170 (2 callers, both inside the merged allocate routines) -- referenced only', 'The SkipListRep vtable slots other than 10/11/19/20 -- listed from RELATIVE records, bodies not examined', 'The SkipListFactory vtable slots other than 19/20 -- listed from RELATIVE records, bodies not examined']}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_RELOCATIONS_EXACT = ['0000064cc538  000000000008 R_X86_64_RELATIVE                    9708d0', '0000064cc548  000000000008 R_X86_64_RELATIVE                    9708f0', '0000064cc558  000000000008 R_X86_64_RELATIVE                    970910', '0000064cc560  000000000008 R_X86_64_RELATIVE                    64cc540', '0000064cc5d0  000000000008 R_X86_64_RELATIVE                    64cc550', '0000064cc5d8  000000000008 R_X86_64_RELATIVE                    5f10180', '0000064cc5e0  000000000008 R_X86_64_RELATIVE                    5f10d00', '0000064cc5e8  000000000008 R_X86_64_RELATIVE                    5f11c40', '0000064cc5f0  000000000008 R_X86_64_RELATIVE                    5f117a0', '0000064cc5f8  000000000008 R_X86_64_RELATIVE                    5f04da0', '0000064d1f98  000000000008 R_X86_64_RELATIVE                    974e90', '0000064d1fa0  000000000008 R_X86_64_RELATIVE                    64cc540', '0000064d1fb0  000000000008 R_X86_64_RELATIVE                    64d1f90', '0000064d1fb8  000000000008 R_X86_64_RELATIVE                    605cc30', '0000064d1fc0  000000000008 R_X86_64_RELATIVE                    605cf80', '0000064d1fc8  000000000008 R_X86_64_RELATIVE                    605d930', '0000064d1fd0  000000000008 R_X86_64_RELATIVE                    605d7b0', '0000064d1fd8  000000000008 R_X86_64_RELATIVE                    605cc20', '0000064d1fe8  000000000008 R_X86_64_RELATIVE                    974ec0', '0000064d1ff8  000000000008 R_X86_64_RELATIVE                    974ef0', '0000064d25b0  000000000008 R_X86_64_RELATIVE                    975160', '0000064d25b8  000000000008 R_X86_64_RELATIVE                    64d1ff0', '0000064d25f8  000000000008 R_X86_64_RELATIVE                    975200', '0000064d2600  000000000008 R_X86_64_RELATIVE                    64cc530', '0000064d26e0  000000000008 R_X86_64_RELATIVE                    64d25f0', '0000064d26e8  000000000008 R_X86_64_RELATIVE                    6063150', '0000064d26f0  000000000008 R_X86_64_RELATIVE                    6065f80', '0000064d26f8  000000000008 R_X86_64_RELATIVE                    6065f60', '0000064d2700  000000000008 R_X86_64_RELATIVE                    6065ec0', '0000064d2708  000000000008 R_X86_64_RELATIVE                    6065fa0', '0000064d2710  000000000008 R_X86_64_RELATIVE                    6066680', '0000064d2718  000000000008 R_X86_64_RELATIVE                    6066710', '0000064d2720  000000000008 R_X86_64_RELATIVE                    6066670', '0000064d2728  000000000008 R_X86_64_RELATIVE                    6066660', '0000064d2730  000000000008 R_X86_64_RELATIVE                    6064930', '0000064d2738  000000000008 R_X86_64_RELATIVE                    5f04d50', '0000064d2740  000000000008 R_X86_64_RELATIVE                    5f04d60', '0000064d2748  000000000008 R_X86_64_RELATIVE                    6065040', '0000064d2750  000000000008 R_X86_64_RELATIVE                    60646d0', '0000064d2758  000000000008 R_X86_64_RELATIVE                    6066f20', '0000064d2760  000000000008 R_X86_64_RELATIVE                    6062fb0', '0000064d2768  000000000008 R_X86_64_RELATIVE                    6062fc0', '0000064d2770  000000000008 R_X86_64_RELATIVE                    6063010', '0000064d2778  000000000008 R_X86_64_RELATIVE                    6063070', '0000064d2780  000000000008 R_X86_64_RELATIVE                    5f04d80', '0000064d2788  000000000008 R_X86_64_RELATIVE                    5e572d0', '0000064d2790  000000000008 R_X86_64_RELATIVE                    5d483f0', '0000064d2798  000000000008 R_X86_64_RELATIVE                    5f05db0', '0000064d27a8  000000000008 R_X86_64_RELATIVE                    64d25a8', '0000064d27b0  000000000008 R_X86_64_RELATIVE                    60633a0', '0000064d27b8  000000000008 R_X86_64_RELATIVE                    6063430', '0000064d27c0  000000000008 R_X86_64_RELATIVE                    609d760', '0000064d27c8  000000000008 R_X86_64_RELATIVE                    609dc40', '0000064d27d0  000000000008 R_X86_64_RELATIVE                    5d32560', '0000064d27d8  000000000008 R_X86_64_RELATIVE                    6095e70', '0000064d27e0  000000000008 R_X86_64_RELATIVE                    6096790', '0000064d27e8  000000000008 R_X86_64_RELATIVE                    5d2e090', '0000064d27f0  000000000008 R_X86_64_RELATIVE                    60956f0', '0000064d27f8  000000000008 R_X86_64_RELATIVE                    609d0e0', '0000064d2800  000000000008 R_X86_64_RELATIVE                    60986b0', '0000064d2808  000000000008 R_X86_64_RELATIVE                    6095710', '0000064d2810  000000000008 R_X86_64_RELATIVE                    609de80', '0000064d2818  000000000008 R_X86_64_RELATIVE                    609d980', '0000064d2820  000000000008 R_X86_64_RELATIVE                    6062f70', '0000064d2828  000000000008 R_X86_64_RELATIVE                    6063970', '0000064d2830  000000000008 R_X86_64_RELATIVE                    5d2e770', '0000064d2838  000000000008 R_X86_64_RELATIVE                    5d2ca00', '0000064d2840  000000000008 R_X86_64_RELATIVE                    6062f80', '0000064d2848  000000000008 R_X86_64_RELATIVE                    6063640', '0000064d2850  000000000008 R_X86_64_RELATIVE                    5f04d90', '0000064d2858  000000000008 R_X86_64_RELATIVE                    6062f90', '0000064d2860  000000000008 R_X86_64_RELATIVE                    6062fa0', '0000064d3418  000000000008 R_X86_64_RELATIVE                    977320', '0000064d3428  000000000008 R_X86_64_RELATIVE                    64d3410', '0000064d3430  000000000008 R_X86_64_RELATIVE                    60957a0', '0000064d3438  000000000008 R_X86_64_RELATIVE                    6095830', '0000064d3440  000000000008 R_X86_64_RELATIVE                    6099030', '0000064d3448  000000000008 R_X86_64_RELATIVE                    60996a0', '0000064d3450  000000000008 R_X86_64_RELATIVE                    5d32560', '0000064d3458  000000000008 R_X86_64_RELATIVE                    6095e70', '0000064d3460  000000000008 R_X86_64_RELATIVE                    6096790', '0000064d3468  000000000008 R_X86_64_RELATIVE                    60958c0', '0000064d3470  000000000008 R_X86_64_RELATIVE                    60956f0', '0000064d3478  000000000008 R_X86_64_RELATIVE                    609d0e0', '0000064d3480  000000000008 R_X86_64_RELATIVE                    60986b0', '0000064d3488  000000000008 R_X86_64_RELATIVE                    6095710', '0000064d3490  000000000008 R_X86_64_RELATIVE                    60985e0', '0000064d3498  000000000008 R_X86_64_RELATIVE                    6095a60', '0000064ed780  000000000008 R_X86_64_RELATIVE                    5f04d90']

def relocations_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_RELOCATIONS_EXACT else 'relocations.txt'

EXPECTED_CALLERS_SHA256 = '13b3c2df2e4bdbcc1678f6d4efc3f96d19f01c242ec6a4d765e5f356fb7dfda3'

def callers_sha256_mismatch(digest):
    return None if digest == EXPECTED_CALLERS_SHA256 else 'callers.tsv'

def main():
    _exact_dir = Path(__file__).resolve().parent
    if frames_exact_mismatch(open(_exact_dir / 'frames.txt').read().splitlines()):
        raise AssertionError('frames.txt exact mismatch')
    if records_exact_mismatch(json.load(open(_exact_dir / 'records.json'))):
        raise AssertionError('records.json exact mismatch')
    if relocations_exact_mismatch(open(_exact_dir / 'relocations.txt').read().splitlines()):
        raise AssertionError('relocations.txt exact mismatch')
    if callers_sha256_mismatch(hashlib.sha256(open(_exact_dir / 'callers.tsv', 'rb').read()).hexdigest()):
        raise AssertionError('callers.tsv exact mismatch')
    data = BINARY.read_bytes()
    segments = load_segments(data)
    records = json.loads((PACKET / "records.json").read_text())
    check_digest(data)
    check_manifest()
    check_reshipped()
    check_excerpts(segments, data)
    check_spots(segments, data)
    check_frames()
    check_relocations()
    check_literals(segments, data, records)
    check_census()
    check_records(segments, data, records)
    check_model_tests()
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
