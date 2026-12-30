#!/usr/bin/env python3
"""RE-004 #3913: the HIP-3 scale table branch of the node #115 perp volume writer 0x44896f0.

Reads the pinned ELF only; the binary is never executed. The writer is interpreted from its
entry to its return with tools/x86_115.py, on the fee-record kind 2 path, for a DEX whose
+0x378 word is 0 (not i64::MIN) and whose +0x408 word is i64::MIN + 1. That sends it to
0x448977b..0x44897b7 and 0x448a034..0x448a0c9, which read a per-asset table at DEX +0x3c0:
an entry vector (+0x3c8 pointer, +0x3d0 length) of 48-byte entries and a hashbrown index table
(+0x3d8 control bytes, +0x3e0 bucket mask) keyed by SipHash keys at +0x3f8/+0x400. The hash
0x47172c0 (with its writer 0x45927a0) and the probe 0x3ed2910 run as target code on a table
laid out from the hash the target code returns. The user map, the window code and the 14-day
readers are served exactly as in RE-004-node115-volume-maker-lane-115, whose Writer this
script reuses; the date row is present, so the window code takes its occupied path.

Each case varies the table: no entry, one entry for another asset, one entry for the fill's
asset with value tag 0..3, and three entries looked up through the hash and probe (present
with tags 0, 2 and 3, and absent). The observation is the (+0x50, +0x58, +0x60) counter delta
(A, B, C) of the user's map value. A is the fill notional scaled by sA, B is unscaled, C is
scaled by sC; each product is then multiplied by DEX +0x4e0 and divided by 10,000.

    python3 research/work-items/RE-004-i3913-volume-writer-scale-table/verify.py [--write]

--write regenerates vectors.tsv; without it the file must equal the regenerated text.
"""

import hashlib
import importlib.util
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "lane_verify", ROOT / "research/work-items/RE-004-node115-volume-maker-lane-115/verify.py")
lane = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lane)

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WRITER = lane.WRITER
SIP, SIP_WRITE, PROBE = 0x47172C0, 0x45927A0, 0x3ED2910
FDES = {WRITER: 0x448A362, SIP: 0x4717433, SIP_WRITE: 0x4592977, PROBE: 0x3ED2A04}

H = x.HEAP_BASE
ENTRIES, CTRL_AREA = H + 0x5400, H + 0x5800
CTRL = CTRL_AREA + 0x100          # index slots sit below the control bytes
BUCKETS = 8
SIP_KEYS = (0x0123456789ABCDEF, 0x0FEDCBA987654321)
ASSET = lane.ASSET                # fill +0x248
OTHER_ASSETS = (3, 11)
FILLER = 0xEE                     # entry bytes +0x09..+0x20 that no claim reads

# (VA, bytes, what the instruction does for the claim)
FACTS = [
    (0x4489762, "31c0", "xorl %eax,%eax"),
    (0x4489764, "483b8778030000", "cmpq 0x378(%rdi),%rax: 0 - word overflows only for i64::MIN"),
    (0x448976B, "710e", "jno: not i64::MIN takes the HIP-3 paths"),
    (0x448977B, "498d4201", "leaq 0x1(%r10),%rax: i64::MIN + 1"),
    (0x448977F, "49398508040000", "cmpq %rax,0x408(%r13)"),
    (0x4489786, "7538", "jne 0x44897c0: other values take the fixed 5.0 * 0.1 path"),
    (0x448978B, "4d8bb5d0030000", "movq 0x3d0(%r13),%r14: table entry count"),
    (0x4489792, "41b501", "movb $0x1,%r13b: no 0.1 factor unless an entry says so"),
    (0x44897A2, "4983fe01", "cmpq $0x1,%r14"),
    (0x44897A6, "0f8588080000", "jne 0x448a034: two or more entries are hashed"),
    (0x44897AC, "488b83c8030000", "movq 0x3c8(%rbx),%rax: entry vector"),
    (0x44897B3, "483b5028", "cmpq 0x28(%rax),%rdx: one entry: compare its key +0x28 with the asset"),
    (0x44897CE, "f20f1005dafafcfb", "movsd 1.0,%xmm0"),
    (0x44897D6, "f20f5de8", "minsd %xmm0,%xmm5: sC = min(entry scale, 1.0)"),
    (0x44897DA, "4584ed", "testb %r13b,%r13b"),
    (0x44897DF, "f20f1005f9fbfcfb", "movsd 0.1,%xmm0"),
    (0x44897E7, "f20f59e8", "mulsd %xmm0,%xmm5: tag 0 multiplies both scales by 0.1"),
    (0x448A045, "488bbbf8030000", "movq 0x3f8(%rbx),%rdi: SipHash key 0"),
    (0x448A04C, "488bb300040000", "movq 0x400(%rbx),%rsi: SipHash key 1"),
    (0x448A053, "e868d22800", "callq 0x47172c0"),
    (0x448A068, "e8a388a4ff", "callq 0x3ed2910"),
    (0x448A06D, "a801", "testb $0x1,%al: found"),
    (0x448A075, "4c39f2", "cmpq %r14,%rdx: index bound"),
    (0x448A0A5, "488d1452", "leaq (%rdx,%rdx,2),%rdx"),
    (0x448A0A9, "48c1e204", "shlq $0x4,%rdx: 48-byte entries"),
    (0x448A0AD, "440fb66c1008", "movzbl 0x8(%rax,%rdx),%r13d: entry tag"),
    (0x448A0B3, "4180fd03", "cmpb $0x3,%r13b"),
    (0x448A0B7, "0f8526010000", "jne 0x448a1e3: other tags load the entry scale"),
    (0x448A0C5, "660f57ed", "xorpd %xmm5,%xmm5: tag 3 gives sC = 0"),
    (0x448A0C9, "e91df7ffff", "jmp 0x44897eb: tag 3 skips the cap and the 0.1 factor"),
    (0x448A1E3, "f20f102c10", "movsd (%rax,%rdx),%xmm5: entry scale +0x00"),
    (0x448A1E8, "e9e1f5ffff", "jmp 0x44897ce: cap at 1.0; r13b = tag, so tag 0 adds the 0.1 factor"),
    (0x448A1C7, "49ba0000000000000080", "movabs $i64::MIN,%r10: absent"),
    (0x448A1D6, "f20f102dd2f0fcfb", "movsd 1.0,%xmm5: absent gives entry scale 1.0"),
    (0x3ED2917, "4c8b4708", "movq 0x8(%rdi),%r8: entries"),
    (0x3ED291B, "488b7710", "movq 0x10(%rdi),%rsi: entry count"),
    (0x3ED2926, "4c8b4f20", "movq 0x20(%rdi),%r9: bucket mask"),
    (0x3ED292A, "488b7f18", "movq 0x18(%rdi),%rdi: control bytes"),
    (0x3ED297B, "498b56f8", "movq -0x8(%r14),%rdx: index slot below the control bytes"),
    (0x3ED2993, "4f3b543028", "cmpq 0x28(%r8,%r14),%r10: entry key"),
]


def require(condition, label):
    if not condition:
        raise ValueError(label)


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def sip_hash(image, key):
    """Run 0x47172c0(k0, k1, key) as target code."""
    m = x.Machine(image)
    m.memory.reset(0x100)
    m.real = frozenset((SIP_WRITE,))
    return m.run(SIP, {x.RDI: SIP_KEYS[0], x.RSI: SIP_KEYS[1], x.RDX: key})


class TableWriter(lane.Writer):
    """The lane packet's writer fixture with the DEX switched to the scale table branch."""

    def __init__(self, image, label, entries, patches=None, hashes=None):
        super().__init__(image, True, 1, 0, patches)
        self.case = label
        mem = self.m.memory
        w = mem.write
        w(lane.DEX + 0x408, 8, lane.I64_MIN + 1)
        w(lane.DEX + 0x3C0, 8, len(entries))
        w(lane.DEX + 0x3C8, 8, ENTRIES)
        w(lane.DEX + 0x3D0, 8, len(entries))
        mem.put_bytes(ENTRIES, bytes(48 * 8))
        mem.put_bytes(CTRL_AREA, bytes(0x200))
        ctrl = bytearray(b"\xff" * (BUCKETS + 16))
        for i, (key, scale, tag) in enumerate(entries):
            row = struct.pack("<QB", f64(scale), tag) + bytes([FILLER]) * 0x17
            digest = hashes[key] if hashes else 0
            row += struct.pack("<QQ", digest, key)
            mem.put_bytes(ENTRIES + 48 * i, row)
            if hashes:
                bucket = digest & (BUCKETS - 1)
                while ctrl[bucket] != 0xFF:
                    bucket = (bucket + 1) & (BUCKETS - 1)
                ctrl[bucket] = ctrl[bucket + 16] = digest >> 57
                w(CTRL - 8 * (bucket + 1), 8, i)
        mem.put_bytes(CTRL, bytes(ctrl))
        w(lane.DEX + 0x3D8, 8, CTRL)
        w(lane.DEX + 0x3E0, 8, BUCKETS - 1)
        w(lane.DEX + 0x3E8, 8, BUCKETS * 7 // 8 - len(entries))
        w(lane.DEX + 0x3F0, 8, len(entries))
        w(lane.DEX + 0x3F8, 8, SIP_KEYS[0])
        w(lane.DEX + 0x400, 8, SIP_KEYS[1])
        self.m.real = self.m.real | {SIP, SIP_WRITE, PROBE}


def cases(hashes):
    def one(tag, scale=0.5, key=ASSET):
        return [(key, scale, tag)]

    def three(present, tag, scale):
        rows = [(OTHER_ASSETS[0], 0.25, 2), (OTHER_ASSETS[1], 0.75, 0)]
        if present:
            rows.insert(1, (ASSET, scale, tag))
        else:
            rows.insert(1, (ASSET + 100, scale, tag))
        return rows

    return [
        ("empty", []),
        ("one other asset", one(0, key=OTHER_ASSETS[0])),
        ("one tag 0 scale 0.5", one(0)),
        ("one tag 0 scale 2.0", one(0, 2.0)),
        ("one tag 1 scale 0.5", one(1)),
        ("one tag 2 scale 0.25", one(2, 0.25)),
        ("one tag 2 scale 7.0", one(2, 7.0)),
        ("one tag 3 scale 0.5", one(3)),
        ("one tag 1 scale NaN", one(1, float("nan"))),
        ("one tag 1 scale -0.5", one(1, -0.5)),
        ("one tag 0 scale 1.0", one(0, 1.0)),
        ("three tag 0 scale 0.5", three(True, 0, 0.5)),
        ("three tag 2 scale 0.25", three(True, 2, 0.25)),
        ("three tag 3 scale 0.5", three(True, 3, 0.5)),
        ("three absent", three(False, 0, 0.5)),
    ]


def run_all(image, hashes, patches=None):
    rows, seen = {}, set()
    for label, entries in cases(hashes):
        multi = len(entries) >= 2
        run = TableWriter(image, label, entries, patches, hashes if multi else None)
        try:
            row = lane.writer_observation(run.run())
            rows[label] = row[3]
            others = (row[0], row[1], row[2], row[4])
            require(others == (1, (row[3][0], 0), 1, (row[3][0], row[3][1])), label + ": lane, user and aggregate")
        except (x.Halt, ValueError, x.EvidenceError) as error:
            rows[label] = ("stopped", str(error))
        seen |= run.m.seen
    return rows, seen


def model(image, entries):
    """sA and sC as read from the code: see FACTS."""
    one, tenth = (struct.unpack("<d", lane.raw(image, va, 8))[0] for va in (0x4592B0, 0x4593E0))
    found = [e for e in entries if e[0] == ASSET]
    if not found:
        return one, one
    _, scale, tag = found[0]
    if tag == 3:
        return one, 0.0
    capped = scale if scale < one else one
    return (tenth, capped * tenth) if tag == 0 else (one, capped)


def amount(scale):
    """In-range inputs only: a product at or below zero becomes 0 (0x4489a3e..0x4489a4b)."""
    scaled = max(int(lane.NOTIONAL * scale), 0)
    return max(int(scaled * lane.RATE), 0) // 10_000


def check_rows(image, rows, hashes):
    for label, entries in cases(hashes):
        row = rows[label]
        require(not (isinstance(row, tuple) and row and row[0] == "stopped"), "%s: %r" % (label, row))
        sa, sc = model(image, entries)
        require(row == (amount(sa), amount(1.0), amount(sc)), "%s: %r vs model %r" % (label, row, (sa, sc)))


# (address, original byte, replacement, label): each must change some case's observation.
CONTROLS = [
    (0x4489786, 0x75, 0x74, "i64::MIN + 1 test inverted"),
    (0x44897B6, 0x28, 0x20, "one-entry key compared at +0x20"),
    (0x44897D8, 0x5D, 0x5F, "minsd becomes maxsd"),
    (0x44897DD, 0x75, 0x74, "0.1 factor applied to nonzero tags"),
    (0x448A0B2, 0x08, 0x09, "tag read from +0x09"),
    (0x448A0B6, 0x03, 0x02, "tag 2 instead of 3 zeroes sC"),
    (0x3ED2925, 0x39, 0x38, "probe control byte from hash >> 56"),
    (0x3ED2997, 0x28, 0x20, "probe compares entry +0x20"),
]


def static_facts(image):
    for start, end in FDES.items():
        require(image.exact_fde(start) == (start, end), "FDE %#x" % start)
    for va, hexbytes, text in FACTS:
        data = bytes.fromhex(hexbytes)
        require(lane.raw(image, va, len(data)) == data, "bytes at %#x (%s): %s" % (
            va, text, lane.raw(image, va, len(data)).hex()))
    return len(FDES), len(FACTS)


def describe(entries):
    return ";".join("%d:%r:%d" % e for e in entries) or "-"


def tsv(rows, hashes):
    lines = ["# RE-004-i3913-volume-writer-scale-table: 0x44896f0 scale table cases interpreted by verify.py",
             "# notional %d, DEX +0x4e0 %r, fill asset %d; DEX +0x378 = 0, +0x408 = i64::MIN + 1" % (
                 lane.NOTIONAL, lane.RATE, ASSET),
             "# label, entries (asset:scale:tag in vector order, '-' for none), A (+0x50), B (+0x58), C (+0x60)"]
    for label, entries in cases(hashes):
        lines.append("\t".join([label, describe(entries)] + [str(v) for v in rows[label]]))
    return "\n".join(lines) + "\n"


def check(write=False):
    image = x.load_image(x.BINARY, SHA)
    fdes, facts = static_facts(image)
    keys = {k for _, entries in cases({}) for k, _, _ in entries}
    hashes = {k: sip_hash(image, k) for k in sorted(keys)}
    require(len({h & (BUCKETS - 1) for h in hashes.values()}) >= 2, "hashes spread over buckets")
    rows, seen = run_all(image, hashes)
    check_rows(image, rows, hashes)
    base = repr(sorted(rows.items()))
    detected = []
    for address, original, replacement, label in CONTROLS:
        require(lane.raw(image, address, 1)[0] == original, "control byte %#x" % address)
        mutated, _ = run_all(image, hashes, {address: replacement})
        require(repr(sorted(mutated.items())) != base, "control not detected: " + label)
        detected.append(label)
    text = tsv(rows, hashes)
    path = HERE / "vectors.tsv"
    if write:
        path.write_text(text, encoding="utf-8")
    require(path.read_text(encoding="utf-8") == text, "vectors.tsv differs from the interpreted cases")
    branch = (0x448977B, 0x44897EE)
    tail = (0x448A034, 0x448A0CE)
    return {
        "target_sha256": SHA,
        "fdes_checked": fdes,
        "byte_facts": facts,
        "cases": len(rows),
        "interpreted_instructions": {
            "0x44896f0": sum(WRITER <= va < FDES[WRITER] for va in seen),
            "0x448977b..0x44897ee": sum(branch[0] <= va < branch[1] for va in seen),
            "0x448a034..0x448a0ce": sum(tail[0] <= va < tail[1] for va in seen),
            "0x448a1c7..0x448a1ed": sum(0x448A1C7 <= va < 0x448A1ED for va in seen),
            "0x47172c0": sum(SIP <= va < FDES[SIP] for va in seen),
            "0x45927a0": sum(SIP_WRITE <= va < FDES[SIP_WRITE] for va in seen),
            "0x3ed2910": sum(PROBE <= va < FDES[PROBE] for va in seen),
        },
        "controls_detected": "%d of %d" % (len(detected), len(CONTROLS)),
        "outputs_sha256": hashlib.sha256(base.encode()).hexdigest(),
        "vectors_tsv_sha256": hashlib.sha256(text.encode()).hexdigest(),
    }


if __name__ == "__main__":
    print(json.dumps(check("--write" in sys.argv[1:]), indent=1))
