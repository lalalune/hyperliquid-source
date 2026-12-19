#!/usr/bin/env python3
"""RE-011 #3918: run the hashed path of the node #115 locus.ust lookup 0x46dc450 as real code.

gate.py covered only the 0- and 1-entry paths of 0x46dc450. With two or more entries it hashes the user with
0x4717440 (keys at map+0x38/+0x40; its write 0x45927a0) and probes the index table with 0x3ed26e0. Here those three
functions run as real code against index-map memory built by this script, for every present key and for absent keys,
including absent keys crafted to share the probe start and the 7-bit tag of a present key. The binary is never
executed: tools/x86_115.py interprets the ELF bytes. Nothing is stubbed except the two panic entries (GOT 0x64df520,
0x64df620), which raise.

    python3 -B hashed.py            # interpret every case and compare with hashed.tsv and hashes.tsv
    python3 -B hashed.py --write    # regenerate both tables
"""
import argparse
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402
from x86_115 import HEAP_BASE, RAX, RDI, RDX, RSI, Halt, Machine, load_image  # noqa: E402

LOOKUP, HASH, WRITE, PROBE = 0x46DC450, 0x4717440, 0x45927A0, 0x3ED26E0
PANICS = {0x64DF520: "panic", 0x64DF620: "panic_bounds_check"}
MAP, QUERY, ENTRIES, TABLE = (HEAP_BASE + i * 0x10000 for i in range(4))
ENTRY, KEY_AT, HASH_AT = 0x60, 0x48, 0x40
M64 = (1 << 64) - 1


def u64(v):
    return struct.pack("<Q", v & M64)


def rotl(x, b):
    return ((x << b) | (x >> (64 - b))) & M64


def sip13(k0, k1, data):
    """SipHash-1-3 (one compression round, three finalisation rounds), written from the SipHash paper."""
    v0, v1 = k0 ^ 0x736F6D6570736575, k1 ^ 0x646F72616E646F6D
    v2, v3 = k0 ^ 0x6C7967656E657261, k1 ^ 0x7465646279746573

    def rnd():
        nonlocal v0, v1, v2, v3
        v0 = (v0 + v1) & M64; v1 = rotl(v1, 13) ^ v0; v0 = rotl(v0, 32)
        v2 = (v2 + v3) & M64; v3 = rotl(v3, 16) ^ v2
        v0 = (v0 + v3) & M64; v3 = rotl(v3, 21) ^ v0
        v2 = (v2 + v1) & M64; v1 = rotl(v1, 17) ^ v2; v2 = rotl(v2, 32)
    full = len(data) // 8 * 8
    for i in range(0, full, 8):
        m = int.from_bytes(data[i:i + 8], "little")
        v3 ^= m; rnd(); v0 ^= m
    b = (len(data) & 0xFF) << 56 | int.from_bytes(data[full:], "little")
    v3 ^= b; rnd(); v0 ^= b
    v2 ^= 0xFF
    rnd(); rnd(); rnd()
    return v0 ^ v1 ^ v2 ^ v3


class Table:
    """An index map as 0x46dc450/0x3ed26e0 read it: entries Vec (+0 cap, +8 ptr, +0x10 len) of 0x60-byte entries
    with the key at +0x48; index table (+0x18 control bytes, +0x20 bucket mask, +0x28 growth left, +0x30 items)
    whose usize slots sit below the control bytes; hasher keys +0x38/+0x40. Insertion follows the probe order of
    0x3ed26e0 (start hash & mask, 16-byte groups, stride +16 each step, tag hash >> 57)."""

    def __init__(self, k0, k1, buckets):
        self.k0, self.k1, self.mask = k0, k1, buckets - 1
        self.ctrl = [0xFF] * (buckets + 16)
        self.slots = [0] * buckets
        self.keys = []

    def set_ctrl(self, i, c):
        self.ctrl[i] = c
        self.ctrl[((i - 16) & self.mask) + 16] = c

    def insert(self, key):
        h = sip13(self.k0, self.k1, key)
        pos, stride = h & self.mask, 0
        while True:
            free = [j for j in range(16) if self.ctrl[pos + j] & 0x80]
            if free:
                slot = (pos + free[0]) & self.mask
                if not self.ctrl[slot] & 0x80:      # small table: the group tail wrapped onto a full bucket
                    slot = next(j for j in range(16) if self.ctrl[j] & 0x80)
                break
            stride += 16
            pos = (pos + stride) & self.mask
        self.set_ctrl(slot, h >> 57)
        self.slots[slot] = len(self.keys)
        self.keys.append(key)

    def remove(self, key):
        """Tombstone the key's slot and swap-remove its entry (the last entry moves into its index)."""
        idx = self.keys.index(key)
        slot = next(s for s in range(self.mask + 1) if not self.ctrl[s] & 0x80 and self.slots[s] == idx)
        self.set_ctrl(slot, 0x80)
        last = len(self.keys) - 1
        if idx != last:
            moved = next(s for s in range(self.mask + 1) if not self.ctrl[s] & 0x80 and self.slots[s] == last)
            self.slots[moved] = idx
            self.keys[idx] = self.keys[last]
        self.keys.pop()

    def lookup(self, key, trace=None):
        """Model of 0x46dc450 -> (found, entry index or None); mirrored by evm::core_writer_gate::UserStateIndex.
        `trace` collects the groups read, tag matches on another key and tombstones in groups passed over."""
        if not self.keys:
            return False, None
        if len(self.keys) == 1:
            return (self.keys[0] == key), (0 if self.keys[0] == key else None)
        h = sip13(self.k0, self.k1, key)
        tag, pos, stride = h >> 57, h & self.mask, 0
        trace = trace if trace is not None else {}
        while True:
            group = self.ctrl[pos:pos + 16]
            trace["groups"] = trace.get("groups", 0) + 1
            for j in range(16):
                if group[j] == tag:
                    idx = self.slots[(pos + j) & self.mask]
                    if self.keys[idx] == key:
                        return True, idx
                    trace["tag_other"] = trace.get("tag_other", 0) + 1
            if 0xFF in group:
                return False, None
            trace["tombs_passed"] = trace.get("tombs_passed", 0) + group.count(0x80)
            stride += 16
            pos = (pos + stride) & self.mask

    def place(self, mem, stored_hash=True, slot_patch=None, at=(MAP, ENTRIES, TABLE)):
        map_at, entries_at, table_at = at
        n, buckets = len(self.keys), self.mask + 1
        rows = bytearray()
        for k in self.keys:
            row = bytearray(b"\x5a" * ENTRY)
            row[HASH_AT:HASH_AT + 8] = u64(sip13(self.k0, self.k1, k) if stored_hash else 0)
            row[KEY_AT:KEY_AT + 20] = k
            rows += row
        mem.put_bytes(entries_at, bytes(rows) or bytes(ENTRY))
        ctrl_at = table_at + buckets * 8
        slots = list(self.slots)
        if slot_patch:
            slots[slot_patch[0]] = slot_patch[1]
        mem.put_bytes(table_at, b"".join(u64(slots[i]) for i in reversed(range(buckets))))
        mem.put_bytes(ctrl_at, bytes(self.ctrl))
        growth = buckets * 7 // 8 - n if buckets > 8 else buckets - 1 - n
        mem.put_bytes(map_at, u64(n) + u64(entries_at) + u64(n) + u64(ctrl_at) + u64(self.mask) + u64(max(growth, 0))
                      + u64(n) + u64(self.k0) + u64(self.k1))


def key_of(label):
    return hashlib.sha256(label.encode()).digest()[:20]


def tsv(text):
    return [line.split("\t") for line in text.splitlines()[1:]]


class Run(Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = frozenset((LOOKUP, HASH, WRITE, PROBE))
        relative = image.relative()
        self.memory.statics.update(relative)
        for slot, name in PANICS.items():
            def hook(mm, name=name):
                raise X.Panicked(name)
            self.slots[relative[slot]] = hook


def call(image, fn, args, setup, patches=None):
    m = Run(image, patches)
    m.memory.reset(0x50000)
    setup(m.memory)
    try:
        rax = m.run(fn, args)
    except X.Panicked as exc:
        return "panic:%s" % exc, None
    except Halt as exc:
        return "halt:%s" % exc, None
    return rax, m.regs[RDX]


def lookup(image, table, query, patches=None, **place):
    def setup(mem):
        table.place(mem, **place)
        mem.put_bytes(QUERY, query)
    rax, _ = call(image, LOOKUP, {RDI: MAP, RSI: QUERY}, setup, patches)
    if isinstance(rax, str):
        return rax
    return "true" if rax & 0xFF == 1 else "false" if rax & 0xFF == 0 else "al:%#x" % (rax & 0xFF)


def probe(image, table, query, **place):
    """0x3ed26e0(map, hash, &key) -> (rax, rdx): rax 1 with the entry index in rdx, or rax 0."""
    def setup(mem):
        table.place(mem, **place)
        mem.put_bytes(QUERY, query)
    rax, rdx = call(image, PROBE, {RDI: MAP, RSI: sip13(table.k0, table.k1, query), RDX: QUERY}, setup)
    if isinstance(rax, str):
        return rax
    return str(rdx) if rax == 1 else "none" if rax == 0 else "rax:%#x" % rax


HASHER_KEYS = ((0, 0), (1, 2), (0x0123456789ABCDEF, 0xFEDCBA9876543210), (M64, M64))


def crafted_absent(table, base, vary_tail):
    """An absent key with the probe start and tag of `base`; it differs only in bytes 16..20 (vary_tail) or only in
    byte 0, so the 16-byte and 4-byte halves of the compare at 0x3ed276d/0x3ed277d are each the deciding half."""
    want = sip13(table.k0, table.k1, base)
    for n in range(1, 1 << 24):
        k = bytearray(base)
        if vary_tail:
            k[16:20] = (int.from_bytes(base[16:20], "little") ^ n).to_bytes(4, "little")
        else:
            k[0] ^= n & 0xFF
            k[1] ^= n >> 8 & 0xFF
            k[2] ^= n >> 16
        h =sip13(table.k0, table.k1, bytes(k))
        if h >> 57 == want >> 57 and h & table.mask == want & table.mask and bytes(k) not in table.keys:
            return bytes(k)
    raise SystemExit("no crafted key")


def shapes():
    """(name, Table, absent keys)."""
    out = []
    for kk, (k0, k1) in enumerate(HASHER_KEYS):
        for buckets, n in ((4, 2), (4, 3), (8, 7), (16, 14), (32, 28)):
            t = Table(k0, k1, buckets)
            for i in range(n):
                t.insert(key_of("ust-%d-%d-%d" % (kk, buckets, i)))
            absent = [key_of("absent-%d-%d-%d" % (kk, buckets, i)) for i in range(3)]
            out.append(("k%d-b%d-n%d" % (kk, buckets, n), t, absent))
    # A cluster: 20 keys whose probe starts at buckets 0..3 of a 32-bucket table, so later keys sit one or two groups
    # past their start and the lookup crosses full groups.
    t = Table(1, 2, 32)
    i = 0
    while len(t.keys) < 20:
        k = key_of("cluster-%d" % i)
        if sip13(1, 2, k) & 31 < 4:
            t.insert(k)
        i += 1
    absent, i = [], 0
    while len(absent) < 3:
        k = key_of("cluster-absent-%d" % i)
        if sip13(1, 2, k) & 31 < 4:
            absent.append(k)
        i += 1
    out.append(("cluster-b32-n20", t, absent))
    # A deeper cluster: 40 keys starting at buckets 0..3 of 64, so the last keys sit in the third group read
    # (offsets 0, 16, 48 from the start: the stride grows by 16 each step).
    t4 = Table(3, 4, 64)
    i = 0
    while len(t4.keys) < 40:
        k = key_of("deep-%d" % i)
        if sip13(3, 4, k) & 63 < 4:
            t4.insert(k)
        i += 1
    deep_absent, i = [], 0
    while len(deep_absent) < 3:
        k = key_of("deep-absent-%d" % i)
        if sip13(3, 4, k) & 63 < 4:
            deep_absent.append(k)
        i += 1
    out.append(("cluster-b64-n40", t4, deep_absent))
    # The same cluster after removing five keys: tombstones (0x80) do not stop the probe, swap-removed entries move.
    t2 = Table(1, 2, 32)
    t2.ctrl, t2.slots, t2.keys = list(t.ctrl), list(t.slots), list(t.keys)
    gone = [t.keys[i] for i in (0, 1, 2, 5, 8)]
    for k in gone:
        t2.remove(k)
    out.append(("cluster-tomb-b32-n15", t2, absent + gone))
    # Collisions on the tag and probe start with a present key, deciding on the last 4 or on the first bytes.
    t3 = Table(*HASHER_KEYS[2], 16)
    for i in range(12):
        t3.insert(key_of("collide-%d" % i))
    out.append(("collide-b16-n12", t3, [crafted_absent(t3, t3.keys[3], True), crafted_absent(t3, t3.keys[7], False)]))
    return out


def cases():
    rows = []
    for name, t, absent in shapes():
        for i, k in enumerate(t.keys):
            rows.append(("%s-present-%d" % (name, i), t, k, {}))
        for i, k in enumerate(absent):
            rows.append(("%s-absent-%d" % (name, i), t, k, {}))
    s = {name: (t, absent) for name, t, absent in shapes()}
    t = s["k2-b16-n14"][0]
    rows.append(("k2-b16-n14-stored-hash-zero-present-5", t, t.keys[5], {"stored_hash": False}))
    return rows


CONTROLS = (
    # (patched byte, value, why, cases that must change)
    (0x46DC45D, 0x74, "`jne` past the one-entry compare becomes `je` (0x46dc45d: 75 -> 74)",
     ("k1-b8-n7-present-3", "k2-b32-n28-present-20")),
    (0x3ED27AA, 0x74, "`jne` on an empty control byte becomes `je` (0x3ed27aa: 75 -> 74)",
     ("cluster-b32-n20-present-19", "k1-b8-n7-absent-0")),
    (0x3ED279A, 0x74, "`jne` after a key mismatch becomes `je` (0x3ed279a: 75 -> 74)",
     ("collide-b16-n12-absent-0", "k1-b16-n14-present-2")),
    (0x4717449, 0x76, "SipHash v0 constant byte 0x75 -> 0x76 (0x4717449)",
     ("k1-b32-n28-present-0", "cluster-tomb-b32-n15-present-4")),
    (0x3ED27B5, 0x00, "the stride no longer grows (0x3ed27b2: add r11, 0x10 -> 0x00; the probe re-reads its group)",
     ("cluster-b64-n40-present-39", "cluster-b32-n20-present-19")),
)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image()
    bad = 0

    # 1. The hasher alone: 0x4717440(k0, k1, &key) against SipHash-1-3 of the 20 key bytes.
    hrows = []
    for k0, k1 in HASHER_KEYS:
        for i in range(6):
            key = key_of("hash-%d" % i) if i < 4 else bytes(20) if i == 4 else b"\xff" * 20

            def setup(mem, key=key):
                mem.put_bytes(QUERY, key)
            rax, _ = call(image, HASH, {RDI: k0, RSI: k1, RDX: QUERY}, setup)
            want = sip13(k0, k1, key)
            if rax != want:
                print("hash differs", hex(k0), hex(k1), key.hex(), rax, hex(want))
                bad += 1
            hrows.append("%016x\t%016x\t%s\t%016x" % (k0, k1, key.hex(), rax if isinstance(rax, int) else 0))
    print("hasher vectors %d" % len(hrows))

    # 2. The lookup and the probe.
    rows, results, counts = [], {}, {"true": 0, "false": 0}
    paths = {"multi_group_found": 0, "multi_group_absent": 0, "three_groups_found": 0, "tag_on_other_key": 0,
             "found_past_tombstone": 0}
    for name, t, key, place in cases():
        got = lookup(image, t, key, **place)
        idx = probe(image, t, key, **place)
        trace = {}
        found, want_idx = t.lookup(key, trace)
        if trace.get("groups", 0) > 1:
            paths["multi_group_found" if found else "multi_group_absent"] += 1
        paths["three_groups_found"] += found and trace.get("groups", 0) >= 3
        paths["tag_on_other_key"] += bool(trace.get("tag_other"))
        paths["found_past_tombstone"] += bool(found and trace.get("tombs_passed"))
        want = "true" if found else "false"
        want_probe = str(want_idx) if found else "none"
        results[name] = got
        counts[got] = counts.get(got, 0) + 1
        if got != want or idx != want_probe:
            print(name, got, idx, "model", want, want_probe)
            bad += 1
        slots = ",".join("%d:%d" % (s, t.slots[s]) for s in range(t.mask + 1) if not t.ctrl[s] & 0x80)
        rows.append("\t".join((name, "%016x" % t.k0, "%016x" % t.k1, str(t.mask), bytes(t.ctrl).hex(), slots,
                               ",".join(k.hex() for k in t.keys), key.hex(), got, idx)))
    print("lookups %d true %d false %d" % (len(rows), counts["true"], counts["false"]))
    print("paths " + " ".join("%s %d" % kv for kv in paths.items()))
    bad += min(paths.values()) == 0

    # 3. Corruption: an index slot that points past the entries hits the bounds check at 0x3ed2756.
    t = dict((n, tt) for n, tt, _ in shapes())["k1-b8-n7"]
    full = next(s for s in range(t.mask + 1) if not t.ctrl[s] & 0x80 and t.slots[s] == 0)
    got = lookup(image, t, t.keys[0], slot_patch=(full, 7))
    print("slot index 7 of 7 entries: %s" % got)
    bad += got != "panic:panic_bounds_check"

    text = "k0\tk1\tkey\thash\n" + "\n".join(hrows) + "\n"
    table_text = ("name\tk0\tk1\tbucket_mask\tctrl_hex\tslots\tkeys\tquery\tlookup_46dc450\tprobe_3ed26e0\n"
                  + "\n".join(rows) + "\n")
    for fname, body in (("hashes.tsv", text), ("hashed.tsv", table_text)):
        if args.write:
            (HERE / fname).write_text(body)
        elif (HERE / fname).read_text() != body:
            print("%s differs from a fresh interpretation" % fname)
            bad += 1

    case_map = {n: (t, k, p) for n, t, k, p in cases()}
    for va, value, why, names in CONTROLS:
        changed = [n for n in names if lookup(image, case_map[n][0], case_map[n][1], patches={va: value},
                                              **case_map[n][2]) != results[n]]
        print("control %#x=%#04x (%s): %d of %d outcomes changed" % (va, value, why, len(changed), len(names)))
        bad += len(changed) != len(names)
    if bad:
        print("FAIL %d" % bad)
        sys.exit(1)
    print("OK")


if __name__ == "__main__":
    main()
