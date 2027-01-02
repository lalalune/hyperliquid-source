#!/usr/bin/env python3
"""RE-005 #3907: the #115 Option<HeartbeatSnapshot> decoder 0x232b210 run end to end from wire bytes.

0x232b210 reads the outer option tag and calls 0x2702800 (HeartbeatSnapshot). That calls the prefix 0x2cf04a0
(Option<ValidatorStakes> through 0x2707930, then Option<BTreeSet<Validator>> through 0x232b4e0), then the trailing
vector 0x232cb60 and its map builder 0x2db0090. The stakes map is 0x2dd27c0 from RE-005-i3907-keyed-map-decode-emulation,
whose harness (allocator, memcpy/memcmp doubles, GOT bindings, map walk) this script imports after checking its digest.
Every row is cut, limited or refused somewhere in that chain and records the result (which sets and maps exist and
what they hold, in iteration order), the error, the cursor, the stored budget and every allocator call in order.
The ELF is read as data after its SHA-256 check (tools/x86_115.py) and never executed.

    python3 research/work-items/RE-005-i3907-heartbeat-decode-emulation/verify.py          # check
    python3 research/work-items/RE-005-i3907-heartbeat-decode-emulation/verify.py --write  # regenerate
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

KM_PATH = ROOT / "research/work-items/RE-005-i3907-keyed-map-decode-emulation/verify.py"
KM_SHA256 = "110477053a191070931f4de53554a05ee46636c2064dfea0ca0d6f0dd376f170"
if hashlib.sha256(KM_PATH.read_bytes()).hexdigest() != KM_SHA256:
    raise SystemExit("keyed-map harness digest changed: %s" % KM_PATH)
_spec = importlib.util.spec_from_file_location("keyed_map_harness", KM_PATH)
KM = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(KM)

OUT = HERE / "vectors.tsv"
SUMMARY = HERE / "verification.json"
ENTRY = 0x232B210
# Interpreted on top of the keyed-map packet's 44 functions; each must be an FDE start.
NEW = {
    0x232B210: "Option<HeartbeatSnapshot>: outer tag, then 0x2702800",
    0x2702800: "HeartbeatSnapshot: prefix, trailing vector, trailing map; cleanup on a trailing error",
    0x2CF04A0: "prefix: Option<ValidatorStakes>, then Option<BTreeSet<Validator>>",
    0x2707930: "ValidatorStakes: map 0x2dd27c0, then set 0x232b4e0",
    0x232B4E0: "BTreeSet<Validator>: length, claim, per-key read, search and insert",
    0x26DE060: "set: insert into a leaf (VacantEntry::insert)",
    0x1C83B40: "set: leaf and internal node split",
    0x232CB60: "trailing Vec<([u8; 20], u64)> with element 0x29356c0",
    0x2DB0090: "trailing map builder: sort, dedup, ring or tree",
}
# GOT slots (R_X86_64_RELATIVE) beyond the keyed-map packet's; checked against .rela.dyn.
RELATIVE = {
    0x64E8658: 0x4F44890,  # long sort of the trailing map builder
    0x64E5468: 0x4F39AF0,  # long sort inside its tree collector 0x23a87b0
    0x64EB588: 0x4E8B1E0,  # partition helper of that sort
}
# Found by running the rows (cleanup, the trailing tree collector); listed so the check is closed.
DISCOVERED = (
    0x23A87B0,  # trailing map tree collector (in-place collect, sort, bulk push)
    0x4F82DB0, 0x4FAA980,  # helpers of the two long sorts
    0x2E064E0,  # drop of Option<ValidatorStakes> on a later prefix error
    0x2447F90,  # B-tree dying-leaf iterator: drop of the set on a trailing error
    0x2784440,  # drop of the stakes inside the snapshot on a trailing error
)
SET = {"leaf": 232, "internal": 328, "parent": 0, "keys": 8, "pidx": 0xE4, "len": 0xE6, "edges": 0xE8}
U64 = KM.MAPS["u64_map"]
NICHE_TREE = 1 << 63
STAKES_NONE = (1 << 63) + 1
OPTION_RANGE = 0x451270  # AllowedEnumVariants for the three option tags
NAMES = {0x5EB0C5: 0x43, 0x5EB108: 0x48, 0x5EB150: 0x65}
SEEN = set()


class Harness(KM.Harness):
    def __init__(self, img, patches=None, refuse=None, real=()):
        super().__init__(img, patches, refuse)
        self.img = img
        self.m.real = frozenset(KM.REAL) | frozenset(NEW) | frozenset(DISCOVERED) | frozenset(real) | frozenset(
            RELATIVE.values())
        for slot, target in RELATIVE.items():
            self.m.memory.statics[slot] = target

    def run_snapshot(self, raw, limit):
        m = self.m
        m.memory.reset(0x8000)
        self.events, self.sizes, self.count, self.bump = [], {}, 0, KM.ARENA
        self.leaf, self.refused = None, False
        m.memory.put_bytes(KM.OUTV, b"\x5a" * 0x80)
        if raw:
            m.memory.put_bytes(KM.INPUT, raw)
        m.memory.put_bytes(KM.DEC, struct.pack("<QQQQQ", 0 if limit is None else 1, limit or 0, KM.INPUT, len(raw), 0))
        try:
            try:
                m.run(ENTRY, {X.RDI: KM.OUTV, X.RSI: KM.DEC})
            finally:
                SEEN.update(m.seen)
            status, output = self.describe()
        except KM.NoReturn as stop:
            status, output = "noreturn", str(stop)
        _, _, ptr, left, read = struct.unpack("<QQQQQ", m.memory.bytes_at(KM.DEC, 40))
        consumed = len(raw) - left
        if ptr != KM.INPUT + consumed:
            raise X.Halt("cursor pointer and length disagree")
        return status, output, consumed, read, ";".join(self.events) or "-"

    # result -------------------------------------------------------------------------------------------
    def describe(self):
        w = struct.unpack("<15Q", self.m.memory.bytes_at(KM.OUTV, 0x78))
        if w[0] == 2:
            return "none", "-"
        if w[0] == 3:
            return "err", self.error(KM.OUTV + 8)
        if w[0] not in (0, 1):
            raise X.Halt("result tag %#x" % w[0])
        owned = {}
        sset = self.set(w[1:4], owned) if w[0] == 1 else "-"
        if w[4] == STAKES_NONE:
            stakes = "-"
        else:
            stakes = "%s/%s" % (self.map(w[4:8], owned), self.set(w[8:11], owned))
        trailing = self.map(w[11:15], owned)
        if owned != self.sizes:
            raise X.Halt("live allocations are not exactly the result's: %s vs %s" % (owned, self.sizes))
        live = ",".join(map(str, sorted(self.sizes.values()))) or "-"
        return "some", "set=%s stakes=%s trailing=%s live=%s" % (sset, stakes, trailing, live)

    def error(self, at):
        mem = self.m.memory
        res = mem.bytes_at(at, 32)
        if res[0] == 5:
            found = struct.unpack_from("<I", res, 4)[0]
            name, size, allowed = struct.unpack_from("<QQQ", res, 8)
            if NAMES.get(name) != size or allowed != OPTION_RANGE:
                raise X.Halt("variant error fields %#x %d %#x" % (name, size, allowed))
            text = bytes(self.img.blob[self.img.offset(name):self.img.offset(name) + size]).decode()
            return "UnexpectedVariant(%s,%d)" % (text, found)
        return KM.error_text(res, 0)

    def key(self, at):
        key = self.m.memory.bytes_at(at, 20)
        return "%02x" % key[19] if key[:19] == b"\x42" * 19 else key.hex()

    def walk(self, root, height, spec, owned, visit):
        mem = self.m.memory
        count = 0

        def node(at, level, parent, index):
            nonlocal count
            if mem.read(at + spec["parent"], 8) != parent:
                raise X.Halt("parent pointer")
            if parent and mem.read(at + spec["pidx"], 2) != index:
                raise X.Halt("parent index")
            n = mem.read(at + spec["len"], 2)
            if not 1 <= n <= 11:
                raise X.Halt("node length %d" % n)
            size = spec["leaf"] if level == 0 else spec["internal"]
            if self.sizes.get(at) != size or at in owned:
                raise X.Halt("node allocation")
            owned[at] = size
            for i in range(n + 1):
                if level:
                    node(mem.read(at + spec["edges"] + 8 * i, 8), level - 1, at, i)
                if i < n:
                    visit(at, i)
                    count += 1
        node(root, height, 0, 0)
        return count

    def set(self, words, owned):
        root, height, length = words
        if root == 0:
            if length:
                raise X.Halt("empty set with a length")
            return "{}"
        keys = []
        n = self.walk(root, height, SET, owned, lambda at, i: keys.append(self.key(at + SET["keys"] + 20 * i)))
        if n != length or keys != sorted(keys) or len(set(keys)) != n:
            raise X.Halt("set length or order")
        return "{%s}" % ",".join(keys)

    def map(self, words, owned):
        a, b, c, d = words
        mem = self.m.memory
        entries = []
        if a == NICHE_TREE:
            n = self.walk(b, c, U64, owned, lambda at, i: entries.append("%s:%x" % (
                self.key(at + U64["keys"] + 20 * i), mem.read(at + U64["vals"] + 8 * i, 8))))
            if n != d:
                raise X.Halt("tree length")
            return "tree len=%d {%s}" % (d, ",".join(entries))
        cap, ptr, head, length = a, b, c, d
        if head != 0 or length > cap:
            raise X.Halt("ring head or length")
        if cap:
            if self.sizes.get(ptr) != cap * 32 or ptr in owned:
                raise X.Halt("ring capacity and allocation disagree")
            owned[ptr] = cap * 32
        elif ptr != 8:
            raise X.Halt("empty ring pointer")
        for i in range(length):
            at = ptr + i * 32
            entries.append("%s:%x" % (self.key(at), mem.read(at + 0x18, 8)))
        return "ring cap=%d len=%d {%s}" % (cap, length, ",".join(entries))


# inputs ------------------------------------------------------------------------------------------------
varint = KM.varint


def key(kid):
    return b"\x42" * 19 + bytes([kid])


def rows(kids, base):
    """A map's wire vector: 20-byte key then a varint u64; the value is base + row index."""
    return varint(len(kids)) + b"".join(key(k) + varint(base + i) for i, k in enumerate(kids))


def keys(kids):
    return varint(len(kids)) + b"".join(key(k) for k in kids)


def snapshot(stakes=None, sset=None, trailing=(), outer=True):
    """stakes = (map kids, set kids) or None; sset = set kids or None; trailing = map kids."""
    out = b"\x01" if outer else b""
    if stakes is None:
        out += b"\x00"
    else:
        out += b"\x01" + rows(stakes[0], 0x10) + keys(stakes[1])
    out += b"\x00" if sset is None else b"\x01" + keys(sset)
    return out + rows(trailing, 0x100000000)


FULL = snapshot(([3, 1, 3], [5, 4, 5]), [9, 7, 8, 7], [0x22, 0x21, 0x22])


def shuffled(n, pool, seed):
    g = KM.Lcg(seed)
    return [g.next(pool) for _ in range(n)]


def cases():
    out = []
    # 1. The outer option tag.
    for raw in (b"", b"\x00", b"\x02", b"\xff", b"\x01"):
        out.append(("outer", raw, None))
    # 2. Every combination of the three options, small and empty containers.
    for stakes in (None, ([], []), ([3, 1, 3], [5, 4, 5])):
        for sset in (None, [], [9, 7, 8, 7]):
            for trailing in ([], [0x22, 0x21, 0x22]):
                out.append(("shape", snapshot(stakes, sset, trailing), None))
    # 3. Sets through leaf and internal splits, in order, reversed, shuffled with repeats.
    for n in (11, 12, 23, 30, 100, 200):
        out.append(("set_asc", snapshot(None, list(range(n)), []), None))
        out.append(("set_desc", snapshot(None, list(range(n))[::-1], []), None))
        out.append(("set_dup", snapshot(None, shuffled(n, max(2, n // 2), n), []), None))
        out.append(("stakes_set", snapshot(([1], shuffled(n, 256, n + 7)), None, []), None))
    # 4. Maps past the ring/tree split in both positions.
    for n in (64, 65, 66, 130):
        out.append(("trailing", snapshot(None, None, list(range(n))[::-1]), None))
        out.append(("stakes_map", snapshot((list(range(n)), [1]), None, []), None))
    out.append(("trailing_dup", snapshot(None, None, shuffled(140, 70, 3)), None))
    # 5. Bad option tags at each position, with the earlier fields present.
    for bad in (2, 0xFF):
        out.append(("tag", b"\x01" + bytes([bad]), None))
        out.append(("tag", b"\x01\x01" + rows([3, 1], 0x10) + keys([5, 4]) + bytes([bad]), None))
        out.append(("tag", b"\x01\x00" + bytes([bad]), None))
    # 6. An element varint that is not a u64 varint, in the stakes map and the trailing map.
    out.append(("varint", b"\x01\x01" + varint(2) + key(1) + b"\x05" + key(2) + b"\xfe", None))
    out.append(("varint", snapshot(([1], [2]), [3], [])[:-1] + varint(2) + key(1) + b"\x05" + key(2) + b"\xfe", None))
    # 7. The full snapshot cut at every byte.
    for cut in range(len(FULL)):
        out.append(("cut", FULL[:cut], None))
    out.append(("full", FULL, None))
    # 8. Every limit up to two past the last that fails.
    for limit in range(0, 400):
        out.append(("limit", FULL, limit))
    return out


def refusal_cases():
    """Refuse the n-th allocation of the full snapshot, and the first leaves of larger containers."""
    out = [("refuse%d" % n, FULL, n) for n in range(1, 12)]
    big = snapshot(([1, 2], list(range(30))), list(range(30)), list(range(70)))
    out += [("refuse_big%d" % n, big, n) for n in range(1, 18)]
    return out


HEADER = "kind\tinput\tlimit\trefuse\tstatus\toutput\tconsumed\tbytes_read\tcalls"


def trim_limits(lines):
    """Keep limit rows up to two past the first limit that succeeds."""
    out, ok = [], None
    for line in lines:
        f = line.split("\t")
        if f[0] != "limit":
            out.append(line)
            continue
        if len(f) < 5 or not f[2].isdigit():
            raise ValueError("malformed limit row: %r" % (line,))
        if ok is not None and int(f[2]) > ok + 2:
            continue
        if ok is None and f[4] == "some":
            ok = int(f[2])
        out.append(line)
    return out


def generate(img, patches=None, safe=False, real=()):
    plain = Harness(img, patches, real=real)
    lines = []
    jobs = [(kind, raw, limit, None) for kind, raw, limit in cases()]
    jobs += [(kind, raw, None, n) for kind, raw, n in refusal_cases()]
    for kind, raw, limit, refuse in jobs:
        h = plain if refuse is None else Harness(img, patches, refuse, real=real)
        try:
            status, output, consumed, read, calls = h.run_snapshot(raw, limit)
            lines.append("\t".join((kind, raw.hex() or "-", "-" if limit is None else str(limit),
                                    "-" if refuse is None else str(refuse), status, output, str(consumed),
                                    str(read), calls)))
        except (X.Halt, X.EvidenceError, X.Panicked, KeyError) as exc:
            if not safe:
                raise
            lines.append("halt\t%s\t%s" % (kind, exc))
    return trim_limits(lines)


def discover(img):
    """Development aid: add every unmodelled direct call target and GOT slot until the rows run."""
    added, rel = [], img.relative()
    while True:
        try:
            generate(img, real=added)
            return added
        except X.Halt as exc:
            hit = re.search(r"unmodelled call to (0x[0-9a-f]+)", str(exc))
            ind = re.search(r"unmodelled indirect call at (0x[0-9a-f]+)", str(exc))
            if hit:
                added.append(int(hit.group(1), 16))
                print("added", hit.group(1), file=sys.stderr)
            elif ind:
                va = int(ind.group(1), 16)
                code = bytes(img.blob[img.offset(va):img.offset(va) + 6])
                if code[:2] != b"\xff\x15":
                    raise
                slot = va + 6 + struct.unpack_from("<i", code, 2)[0]
                RELATIVE[slot] = rel[slot]
                print("slot %#x -> %#x" % (slot, rel[slot]), file=sys.stderr)
            else:
                raise


MUTANTS = (
    (0x232B522, 0x14, 0x15, "set: per-key claim 20 -> 21 bytes"),
    (0x232B63B, 0xEC, 0xED, "set: per-key unclaim 20 -> 19 bytes"),
    (0x232B6DF, 0x14, 0x13, "set search: memcmp length 20 -> 19"),
    (0x2CF0533, 0x01, 0x02, "prefix: stakes option Some tag 1 -> 2"),
    (0x2CF0645, 0x01, 0x02, "prefix: set option Some tag 1 -> 2"),
    (0x2DB00D1, 0x40, 0x3F, "trailing map: ring/tree split after 64 rows -> after 63"),
)


def check_bindings(img):
    extents = KM.check_bindings(img)
    rel = img.relative()
    for slot, target in RELATIVE.items():
        if rel.get(slot) != target:
            raise X.EvidenceError("GOT slot %#x -> %#x, expected %#x" % (slot, rel.get(slot, 0), target))
        extents[target] = img.exact_fde(target)[1]
    for start in list(NEW) + list(DISCOVERED) + list(RELATIVE.values()):
        extents[start] = img.exact_fde(start)[1]
    for va, original, _, _ in MUTANTS:
        if img.blob[img.offset(va)] != original:
            raise X.EvidenceError("mutant byte at %#x is not %#x" % (va, original))
    for name, size in NAMES.items():
        text = bytes(img.blob[img.offset(name):img.offset(name) + size])
        if not text.startswith(b"core::option::Option<"):
            raise X.EvidenceError("type name at %#x" % name)
    return extents


def main():
    img = X.load_image()
    if "--discover" in sys.argv:
        print(",".join("%#x" % a for a in discover(img)))
        return 0
    extents = check_bindings(img)
    lines = generate(img)
    seen = frozenset(SEEN)
    text = "\n".join([HEADER, *lines]) + "\n"
    reference = set(lines)
    controls = []
    for va, original, replacement, label in MUTANTS:
        changed = sum(1 for line in generate(img, {va: replacement}, safe=True) if line not in reference)
        if changed == 0:
            raise X.EvidenceError("mutant not detected: %s" % label)
        controls.append({"va": "%#x" % va, "from": "%#04x" % original, "to": "%#04x" % replacement,
                         "label": label, "changed_rows": changed})
    counts = {}
    for line in lines:
        f = line.split("\t")
        key_ = f[4] if f[4] != "err" else f[5].split("(")[0]
        counts[key_] = counts.get(key_, 0) + 1
    summary = {
        "target_sha256": X.SHA256,
        "keyed_map_harness_sha256": KM_SHA256,
        "rows": len(lines),
        "outcomes": counts,
        "vectors_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "coverage": KM.coverage(img, seen, {s: e for s, e in extents.items() if s in NEW or s in DISCOVERED or s in RELATIVE.values()}),
        "mutants": controls,
    }
    blob = json.dumps(summary, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        OUT.write_text(text)
        SUMMARY.write_text(blob)
        print("WROTE %d rows" % len(lines))
        return 0
    if OUT.read_text() != text or SUMMARY.read_text() != blob:
        print("MISMATCH: vectors.tsv or verification.json differs from the target", file=sys.stderr)
        return 1
    print("OK: %d rows from the #115 Option<HeartbeatSnapshot> decoder run end to end; %d target mutants detected"
          % (len(lines), len(controls)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
