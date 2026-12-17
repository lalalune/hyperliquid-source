#!/usr/bin/env python3
"""RE-001 #3925: interpret node #115 sub-account FDEs for the Rust `vaults` crate (behavior vectors).

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets authenticated .eh_frame FDEs read from
artifacts/node/115/hl-node; the Rust integration tests in src/vaults/tests replay the committed rows.

Sections (each: authenticated FDE, interpreted rows, byte-patch mutation controls):
  is_sub_account  0x366b040..0x366b0c6  -> src/vaults/tests/sub_account_is_sub_account_115.tsv
  master_lookup   0x366af60..0x366b035  -> src/vaults/tests/sub_account_master_lookup_115.tsv

    python3 research/work-items/RE-001-node115-vaults-behavior-subaccount/verify.py           # re-derive and compare
    python3 research/work-items/RE-001-node115-vaults-behavior-subaccount/verify.py --write   # regenerate rows
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

TESTS = ROOT / "src/vaults/tests"
RESULT = PACKET / "verification.json"
M64 = (1 << 64) - 1

# Shared IndexMap / SubAccountTracker helper addresses verified in
# RE-001-i3925-sub-account-lookup-relocations.
HASH_USER = 0x4717440
INDEXMAP_FIND = 0x3ED25B0
PANIC_BOUNDS_SLOT = 0x64DF620
PANIC_BOUNDS_HOOK = 0xDEAD1001
MAP_RS_LOC = 0x6493B30

# Layout offsets of SubAccountTracker::sub_account_to_master (IndexMap<Address, Address>)
TRACKER_BASE = x.HEAP_BASE
SRET_PTR = x.HEAP_BASE + 0xC0
USER_PTR = x.HEAP_BASE + 0x100
ENTRIES_PTR = x.HEAP_BASE + 0x200
ARENA_USED = 0x4000
SEED0 = 0x115_0001_2345_6789
SEED1 = 0x115_9876_5432_10FE


def lcg(seed):
    state = seed
    while True:
        state = (state * 6364136223846793005 + 1442695040888963407) & M64
        yield state


def det_hash(seed0, seed1, key_bytes):
    """Non-symmetric deterministic hash model for 0x4717440 hook (depends on both seed0 and seed1)."""
    h = (seed0 * 0x9E3779B97F4A7C15 + seed1 * 0xBF58476D1CE4E5B9 + 0x115) & M64
    for b in key_bytes:
        h = ((h ^ b) * 0x100000001B3) & M64
    return h ^ (h >> 33)


def addr_from_rng(rng):
    chunks = [next(rng) for _ in range(3)]
    return b"".join(c.to_bytes(8, "little") for c in chunks)[:20]


def addr_pattern(tag):
    return bytes((tag + i * 7) & 0xFF for i in range(20))


def flip_byte(addr, idx, mask=0x01):
    buf = bytearray(addr)
    buf[idx] ^= mask
    return bytes(buf)


def fmt_entries(entries):
    if not entries:
        return "-"
    return ",".join(f"{k.hex()}:{v.hex()}" for k, v in entries)


class SubAccountLookupRig(x.Machine):
    """Interprets SubAccountTracker lookup FDEs with IndexMap hooks at 0x4717440 and 0x3ed25b0."""

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.force_oob_idx = False
        self.last_panic = None
        self.memory.statics[PANIC_BOUNDS_SLOT] = PANIC_BOUNDS_HOOK
        self.calls = {
            HASH_USER: self._hash_user,
            INDEXMAP_FIND: self._indexmap_find,
        }
        self.slots = {
            PANIC_BOUNDS_HOOK: self._panic_bounds,
        }

    def _panic_bounds(self, m):
        self.last_panic = (m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX])
        raise x.Panicked("panic_bounds_check")

    def _hash_user(self, m):
        seed0 = m.regs[x.RDI] & M64
        seed1 = m.regs[x.RSI] & M64
        user_ptr = m.regs[x.RDX]
        key = m.memory.bytes_at(user_ptr, 20)
        m.regs[x.RAX] = det_hash(seed0, seed1, key)

    def _indexmap_find(self, m):
        core = m.regs[x.RDI]
        wanted_hash = m.regs[x.RSI] & M64
        user_ptr = m.regs[x.RDX]
        if core < x.HEAP_BASE or core + 0x18 > x.HEAP_BASE + ARENA_USED:
            raise x.Halt("bad core ptr: %#x" % core)
        entries_ptr = m.memory.read(core + 0x08, 8)
        count = m.memory.read(core + 0x10, 8)
        if count > 64 or entries_ptr < x.HEAP_BASE or entries_ptr + 48 * count > x.HEAP_BASE + ARENA_USED:
            raise x.Halt("bad entries table: ptr=%#x len=%#x" % (entries_ptr, count))
        if self.force_oob_idx:
            m.regs[x.RAX] = 1
            m.regs[x.RDX] = count
            m.keep_rdx = True
            return
        key = m.memory.bytes_at(user_ptr, 20)
        for idx in range(count):
            base = entries_ptr + 48 * idx
            entry_hash = m.memory.read(base, 8)
            entry_key = m.memory.bytes_at(base + 8, 20)
            if entry_hash == wanted_hash and entry_key == key:
                m.regs[x.RAX] = 1
                m.regs[x.RDX] = idx
                m.keep_rdx = True
                return
        m.regs[x.RAX] = 0
        m.regs[x.RDX] = 0
        m.keep_rdx = True

    def load_tracker(self, entries, user, seed0=SEED0, seed1=SEED1, corrupt_single_hash=False):
        mem = self.memory
        mem.reset(ARENA_USED)
        mem.write(TRACKER_BASE + 0x50, 8, ENTRIES_PTR if entries else 0)
        mem.write(TRACKER_BASE + 0x58, 8, len(entries))
        mem.write(TRACKER_BASE + 0x80, 8, seed0)
        mem.write(TRACKER_BASE + 0x88, 8, seed1)
        for idx, (sub_addr, master_addr) in enumerate(entries):
            base = ENTRIES_PTR + 48 * idx
            h = 0xDEAD_BEEF_CAFE_BABE if (corrupt_single_hash and len(entries) == 1) else det_hash(seed0, seed1, sub_addr)
            mem.write(base, 8, h)
            mem.put_bytes(base + 8, sub_addr)
            mem.put_bytes(base + 0x1C, master_addr)
        mem.put_bytes(USER_PTR, user)
        mem.put_bytes(SRET_PTR, bytes([0xAA] * 21))


# --------------------------------------------------------------------------- is_sub_account
IS_SUB_ACCOUNT, IS_SUB_ACCOUNT_END = 0x366B040, 0x366B0C6
IS_SUB_ACCOUNT_HEADER = "entries\tuser\tis_sub_account"


def is_sub_account_cases():
    # 1. len == 0 fast path
    for user in (
        bytes(20),
        bytes([0xFF] * 20),
        addr_pattern(1),
        addr_pattern(0x5A),
        bytes(range(20)),
        bytes(range(20, 40)),
    ):
        yield [], user, False

    # 2. len == 1 fast path: exact matches, hash-independence, master-independence,
    #    and single-bit mismatches at EVERY byte offset 0..20 (covering movdqu 0..16 + movd 16..20).
    for idx, (sub, master) in enumerate((
        (bytes(20), addr_pattern(0xA0)),
        (bytes([0xFF] * 20), addr_pattern(0xB0)),
        (bytes(range(20)), bytes(range(100, 120))),
        (addr_pattern(0x33), addr_pattern(0x77)),
    )):
        yield [(sub, master)], sub, (idx % 2 == 1)
        yield [(sub, master)], master, False

    anchor_sub = bytes(range(1, 21))
    anchor_master = bytes(range(0x80, 0x80 + 20))
    yield [(anchor_sub, anchor_master)], anchor_sub, True
    for pos in range(20):
        yield [(anchor_sub, anchor_master)], flip_byte(anchor_sub, pos, 0x01), False
        yield [(anchor_sub, anchor_master)], flip_byte(anchor_sub, pos, 0x80), False

    # 3. len >= 2 hash + IndexMapCore::get_index_of path
    for size in (2, 3, 5, 8, 12):
        entries = [(addr_pattern(10 * size + i), addr_pattern(200 + i)) for i in range(size)]
        for pick in sorted({0, size // 2, size - 1}):
            yield entries, entries[pick][0], False
        yield entries, addr_pattern(0xFE), False
        yield entries, entries[0][1], False
        for pos in (0, 7, 15, 16, 19):
            yield entries, flip_byte(entries[-1][0], pos, 0x01), False

    # 4. Deterministic pseudo-random vectors across lengths 0..10
    rng = lcg(0x115_B040)
    for step in range(96):
        n = step % 11
        seen_keys = set()
        entries = []
        while len(entries) < n:
            k = addr_from_rng(rng)
            if k not in seen_keys:
                seen_keys.add(k)
                entries.append((k, addr_from_rng(rng)))
        if n > 0 and step % 2 == 0:
            user = entries[step % n][0]
        elif n > 0 and step % 5 == 0:
            user = flip_byte(entries[0][0], step % 20, 0x04)
        else:
            user = addr_from_rng(rng)
        yield entries, user, False


def is_sub_account_rows(image, patches=None, sink=None):
    rig = SubAccountLookupRig(image, patches)
    if sink is not None:
        sink.append(rig)
    for entries, user, corrupt_single_hash in is_sub_account_cases():
        rig.load_tracker(entries, user, corrupt_single_hash=corrupt_single_hash)
        got = rig.run(IS_SUB_ACCOUNT, {x.RDI: TRACKER_BASE, x.RSI: USER_PTR}) & 0xFF
        if got > 1:
            raise x.EvidenceError("non-bool tag %#x" % got)
        yield f"{fmt_entries(entries)}\t{user.hex()}\t{got}"


IS_SUB_ACCOUNT_CONTROLS = (  # (address, original, replacement)
    (0x366B043, 0x58, 0x50),  # entries.len offset +0x58 -> +0x50
    (0x366B047, 0x74, 0x75),  # len == 0 je -> jne
    (0x366B04C, 0x01, 0x02),  # cmp rax, 1 -> cmp rax, 2
    (0x366B05B, 0x08, 0x09),  # len==1 entry0 key[0..16] offset +8 -> +9
    (0x366B064, 0x10, 0x11),  # len==1 user[16..20] offset +0x10 -> +0x11
    (0x366B069, 0x18, 0x19),  # len==1 entry0 key[16..20] offset +0x18 -> +0x19
    (0x366B077, 0xFF, 0xFE),  # len==1 cmp eax, 0xffff -> 0xfffe
    (0x366B07C, 0x94, 0x95),  # len==1 sete al -> setne al
    (0x366B089, 0x48, 0x40),  # len>=2 lea rbx, [rdi + 0x48] -> [rdi + 0x40]
    (0x366B08D, 0x80, 0x88),  # len>=2 seed0 offset +0x80 -> +0x88
    (0x366B094, 0x88, 0x80),  # len>=2 seed1 offset +0x88 -> +0x80
    (0x366B0BA, 0x01, 0x00),  # len>=2 cmp rax, 1 -> cmp rax, 0
    (0x366B0BC, 0x94, 0x95),  # len>=2 sete al -> setne al
)


# --------------------------------------------------------------------------- master_lookup
MASTER_LOOKUP, MASTER_LOOKUP_END = 0x366AF60, 0x366B035
MASTER_LOOKUP_HEADER = "entries\tuser\tfound\tmaster"


def master_lookup_cases():
    # 1. len == 0 fast path
    for user in (
        bytes(20),
        bytes([0xFF] * 20),
        addr_pattern(1),
        addr_pattern(0x5A),
        bytes(range(20)),
        bytes(range(20, 40)),
    ):
        yield [], user, False

    # 2. len == 1 fast path: exact hits with distinct 20-byte masters, hash independence,
    #    and single-bit mismatches at EVERY byte offset 0..20.
    for idx, (sub, master) in enumerate((
        (bytes(20), bytes(range(0x10, 0x24))),
        (bytes([0xFF] * 20), bytes(range(0xA0, 0xB4))),
        (bytes(range(20)), bytes(range(0x40, 0x54))),
        (addr_pattern(0x33), addr_pattern(0x77)),
    )):
        yield [(sub, master)], sub, (idx % 2 == 1)
        yield [(sub, master)], master, False

    anchor_sub = bytes(range(1, 21))
    anchor_master = bytes(range(0x80, 0x80 + 20))
    yield [(anchor_sub, anchor_master)], anchor_sub, True
    for pos in range(20):
        yield [(anchor_sub, anchor_master)], flip_byte(anchor_sub, pos, 0x01), False
        yield [(anchor_sub, anchor_master)], flip_byte(anchor_sub, pos, 0x80), False

    # 3. len >= 2 hash + IndexMapCore::get_index_of + 48-byte entry stride val copy
    for size in (2, 3, 5, 8, 12):
        entries = [(addr_pattern(10 * size + i), addr_pattern(150 + 3 * i)) for i in range(size)]
        # Hit EVERY index to verify idx*48 stride arithmetic across all positions
        for pick in range(size):
            yield entries, entries[pick][0], False
        yield entries, addr_pattern(0xFE), False
        yield entries, entries[0][1], False
        for pos in (0, 7, 15, 16, 19):
            yield entries, flip_byte(entries[-1][0], pos, 0x01), False

    # 4. Deterministic pseudo-random vectors across lengths 0..10
    rng = lcg(0x115_AF60)
    for step in range(96):
        n = step % 11
        seen_keys = set()
        entries = []
        while len(entries) < n:
            k = addr_from_rng(rng)
            if k not in seen_keys:
                seen_keys.add(k)
                entries.append((k, addr_from_rng(rng)))
        if n > 0 and step % 2 == 0:
            user = entries[step % n][0]
        elif n > 0 and step % 5 == 0:
            user = flip_byte(entries[0][0], step % 20, 0x04)
        else:
            user = addr_from_rng(rng)
        yield entries, user, False


def master_lookup_rows(image, patches=None, sink=None):
    rig = SubAccountLookupRig(image, patches)
    if sink is not None:
        sink.append(rig)
    for entries, user, corrupt_single_hash in master_lookup_cases():
        rig.load_tracker(entries, user, corrupt_single_hash=corrupt_single_hash)
        ret = rig.run(MASTER_LOOKUP, {x.RDI: SRET_PTR, x.RSI: TRACKER_BASE, x.RDX: USER_PTR})
        if ret != SRET_PTR:
            raise x.EvidenceError("sret return mismatch: %#x" % ret)
        tag = rig.memory.read(SRET_PTR, 1)
        if tag > 1:
            raise x.EvidenceError("non-option tag %#x" % tag)
        master = rig.memory.bytes_at(SRET_PTR + 1, 20).hex() if tag == 1 else "-"
        yield f"{fmt_entries(entries)}\t{user.hex()}\t{tag}\t{master}"

    # Explicit bounds-check probe on the unpatched binary covering the cold
    # panic_bounds_check block (0x366b01f..0x366b035) when get_index_of
    # returns an out-of-range index (idx == len).
    if patches is None:
        oob_entries = [(addr_pattern(1), addr_pattern(2)), (addr_pattern(3), addr_pattern(4))]
        rig.load_tracker(oob_entries, oob_entries[0][0])
        rig.force_oob_idx = True
        rig.last_panic = None
        try:
            rig.run(MASTER_LOOKUP, {x.RDI: SRET_PTR, x.RSI: TRACKER_BASE, x.RDX: USER_PTR})
            raise x.EvidenceError("expected panic_bounds_check on idx == len")
        except x.Panicked:
            if rig.last_panic != (2, 2, MAP_RS_LOC):
                raise x.EvidenceError("unexpected panic_bounds_check args: %r" % (rig.last_panic,))
        finally:
            rig.force_oob_idx = False


MASTER_LOOKUP_CONTROLS = (  # (address, original, replacement)
    (0x366AF6C, 0x58, 0x50),  # entries.len offset +0x58 -> +0x50
    (0x366AF70, 0x74, 0x75),  # len == 0 je -> jne
    (0x366AF75, 0x01, 0x02),  # cmp rbx, 1 -> cmp rbx, 2
    (0x366AF84, 0x08, 0x09),  # len==1 entry0 key[0..16] offset +8 -> +9
    (0x366AF8D, 0x10, 0x11),  # len==1 user[16..20] offset +0x10 -> +0x11
    (0x366AF92, 0x18, 0x19),  # len==1 entry0 key[16..20] offset +0x18 -> +0x19
    (0x366AFA3, 0xFF, 0xFE),  # len==1 cmp ecx, 0xffff -> 0xfffe
    (0x366AFB5, 0x48, 0x40),  # len>=2 lea r14, [rsi + 0x48] -> [rsi + 0x40]
    (0x366AFB9, 0x80, 0x88),  # len>=2 seed0 offset +0x80 -> +0x88
    (0x366AFC3, 0x88, 0x80),  # len>=2 seed1 offset +0x88 -> +0x80
    (0x366AFDF, 0x74, 0x75),  # len>=2 test al, 1; je -> jne
    (0x366AFE4, 0x73, 0x72),  # bounds check jae -> jb (triggers panic_bounds_check)
    (0x366AFF4, 0x04, 0x05),  # stride shl rcx, 4 (48 B) -> shl rcx, 5 (96 B)
    (0x366AFF8, 0x2C, 0x28),  # val[16..20] offset +0x2c -> +0x28
    (0x366B001, 0x1C, 0x18),  # val[0..16] offset +0x1c -> +0x18
    (0x366B008, 0x01, 0x00),  # Option::Some tag mov dl, 1 -> mov dl, 0
)


def mutate(image, rows_fn, address, original, replacement, baseline):
    if image.blob[image.offset(address)] != original:
        raise x.EvidenceError("control byte moved: %#x" % address)
    changed, stopped = 0, False
    try:
        for want, got in zip(baseline, rows_fn(image, {address: replacement})):
            changed += want != got
    except (x.Halt, x.EvidenceError, x.Panicked):
        stopped = True
    if not changed and not stopped:
        raise x.EvidenceError("control %#x has no effect" % address)
    return {"va": hex(address), "from": original, "to": replacement, "rows_changed": changed, "stopped": stopped}


def section(image, name, start, end, header, rows_fn, controls, table_path):
    if image.exact_fde(start) != (start, end):
        raise x.EvidenceError("%s FDE moved" % name)
    sink = []
    machine_rows = list(rows_fn(image, None, sink))
    seen = set().union(*(m.seen for m in sink))
    results = [mutate(image, rows_fn, *row, machine_rows) for row in controls]
    body = [row.va for row in x.decode_range(image, start, end)]
    missed = [hex(va) for va in body if va not in seen]
    table = header + "\n" + "\n".join(machine_rows) + "\n"
    offset = image.offset(start)
    return table, {
        "start": hex(start), "end": hex(end), "instructions": len(body), "not_executed": missed,
        "body_sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest(),
        "controls": results,
        "rows": {"path": str(table_path.relative_to(ROOT)), "count": len(machine_rows),
                 "sha256": hashlib.sha256(table.encode()).hexdigest()},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    image = x.load_image()
    result = {"target_sha256": x.SHA256, "sections": {}}
    tables = {}

    for name, start, end, header, rows_fn, controls, filename in (
        ("is_sub_account", IS_SUB_ACCOUNT, IS_SUB_ACCOUNT_END, IS_SUB_ACCOUNT_HEADER,
         is_sub_account_rows, IS_SUB_ACCOUNT_CONTROLS, "sub_account_is_sub_account_115.tsv"),
        ("master_lookup", MASTER_LOOKUP, MASTER_LOOKUP_END, MASTER_LOOKUP_HEADER,
         master_lookup_rows, MASTER_LOOKUP_CONTROLS, "sub_account_master_lookup_115.tsv"),
    ):
        path = TESTS / filename
        tables[path], info = section(image, name, start, end, header, rows_fn, controls, path)
        result["sections"][name] = info

    text = json.dumps(result, indent=1) + "\n"
    if write:
        for table_path, table in tables.items():
            table_path.write_text(table)
        RESULT.write_text(text)
    else:
        for table_path, table in tables.items():
            if table_path.read_text() != table:
                raise x.EvidenceError("stored rows differ: %s" % table_path)
        if RESULT.read_text() != text:
            raise x.EvidenceError("stored result differs")
    for name, info in result["sections"].items():
        print("%s: %d rows, %d controls (%s..%s)" % (name, info["rows"]["count"], len(info["controls"]),
                                                      info["start"], info["end"]))


if __name__ == "__main__":
    main()
