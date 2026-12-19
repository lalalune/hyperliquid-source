#!/usr/bin/env python3
"""Run the node #115 validator lifecycle body 0x3c3d480 on its own bytes (issue #3928).

Reads artifacts/node/115/hl-node (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301) and interprets, with
tools/x86_115.py, the lifecycle body 0x3c3d480..0x3c3f412 on its change-profile, unregister
and register arms. Every callee the cases reach runs on target bytes, including the profile
wrapper 0x3c3a700, the signer-change guard 0x3c377b0, the cooldown deadline 0x3d66200,
jail_validator 0x3c35a10 and the retirement writer 0x3c36ba0. Stubs: the allocator,
deallocator, memcpy/memmove/memcmp and the per-chain protected-key accessor 0x46f3fc0
(slot 0x64e5be8), which returns the case's BTreeSet. The binary is never executed.

    python3 emulate.py            # re-derive vectors.tsv, compare it, run the byte controls
    python3 emulate.py --write    # rewrite vectors.tsv
"""
from __future__ import annotations

import argparse
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, R8, R9, RAX, RCX, RDI, RDX, RSI, SHA256, Halt, Machine, decode_range, load_image,
)

# RE-008-i3928-jailing-body-emulation (pinned by its MANIFEST): chrono time codec,
# memcmp/memmove stand-ins and the bump allocator.
_spec = importlib.util.spec_from_file_location(
    "jailing_body_emulation", HERE.parent / "RE-008-i3928-jailing-body-emulation" / "emulate.py")
jb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(jb)

BODY = (0x3C3D480, 0x3C3F412)
VECTORS = HERE / "vectors.tsv"
HEADER = "arm\tcase\tinputs\tstatus\tpost"
MIN = 1 << 63
CHAIN = 2
EPOCH = (719_163, 0, 0)
NOW = (739_000, 43_200, 500)
T0 = (738_000, 100, 0)

# Callees executed on target bytes. Each start is checked against its exact FDE.
REAL = {
    0x3C3A700: "profile wrapper (validation against the other profiles and retired signers)",
    0x469B540: "ValidatorProfile primitive check (slot 0x64e9650)",
    0x455A9E0: "ring search, retired signers (+0x1e8, 0x38-B rows)",
    0x4554CB0: "ring search, profiles (+0xd0, 0x70-B rows)",
    0x4554E80: "ring search, delegation totals (+0x110, 0x40-B rows)",
    0x4555050: "ring search, time rows (+0x288, 0x30-B rows)",
    0x3CDD700: "profile insert/replace (+0xd0)",
    0x4549EA0: "VecDeque insert at index, 0x70-B rows",
    0x4577CE0: "VecDeque wrap_copy, 0x70-B rows",
    0x3D11330: "profile drop",
    0x3D08DF0: "status drop",
    0x3CEAF10: "time-row lookup (+0x288)",
    0x3D66200: "cooldown deadline (slot 0x64e7e88)",
    0x15ED960: "f64 seconds to Duration",
    0x162A9A0: "NaiveTime::overflowing_add_signed",
    0x16290D0: "NaiveDate::add_days",
    0x3C377B0: "signer-change guard (slot 0x64e7f00)",
    0x3C35A10: "jail_validator",
    0x37C5980: "B-tree/ring step used by jail_validator",
    0x370BED0: "BTreeSet<Address> insert (+0x180)",
    0x3506430: "B-tree leaf insert",
    0x3C36BA0: "retirement writer (+0x48 round, +0x180, +0x1e8)",
    0x4548F00: "VecDeque insert at index, 0x38-B rows",
    0x4577220: "VecDeque wrap_copy, 0x38-B rows",
    0x3CE5780: "active-map remove (+0x10)",
    0x4557AD0: "ring search, active map (+0x10, 0x28-B rows)",
    0x4574800: "VecDeque wrap_copy, 0x28-B rows",
    0x4562050: "ring remove, profiles (+0xd0)",
    0x4562190: "ring remove, time rows (+0x288)",
    0x4575F60: "VecDeque wrap_copy, 0x30-B rows",
    0x4225B80: "register_active_validator (+0x10)",
    0x3CCA750: "L1Map::entry, active map",
    0x454D470: "VecDeque insert at index, 0x28-B rows",
    0x454A910: "VecDeque insert at index, 0x30-B rows",
    0x3F1A500: "occupied time-row replace",
    0x3D3B020: "guard scan over the protected keys",
    0x3C3F5A0: "per-key signer status lookup (slot 0x64e4f48)",
    0x37C1F00: "retired-owner scan step of the guard",
}
STUBS = {
    0x46F3FC0: "protected keys for the chain (slot 0x64e5be8): returns the case's BTreeSet",
    "malloc": "0x6355830 via 0x64df480: bump allocator",
    "realloc": "0x635a7a0 via 0x64df588: bump allocator with copy",
    "dealloc": "0x635de30 via 0x64df4a0: no-op",
    "memcmp": "GLOB_DAT 0x64dfb50, Python memcmp",
    "memmove": "GLOB_DAT 0x64df568 and memcpy 0x64df508, Python copy",
}
CONTROLS = (
    ("unregister_total_test_inverted", 0x3C3DAD2, 0x74, 0x75),   # je -> jne after cmpq $0,0x20(%rbx)
    ("name_guard_0x64", 0x3C3E164, 0x65, 0x64),                  # cmp $0x65,%r14 -> $0x64
    ("description_guard_0x3e8", 0x3C3E2FF, 0xE9, 0xE8),          # cmp $0x3e9,%r15 -> $0x3e8
    ("commission_fallback_inverted", 0x3C3E7CA, 0x00, 0x01),     # cmpb $0x0,0x37(%rsp) -> $0x1
    ("signer_guard_inverted", 0x3C3E96B, 0x84, 0x85),            # je 0x3c3f087 -> jne
    ("ip_jail_skip_ignored", 0x3C3E9DD, 0x00, 0x02),             # cmpb $0x0,0x35(%rsp) -> $0x2
    ("retire_unchanged_signer", 0x3C3EA32, 0x84, 0x85),          # je 0x3c3e780 -> jne
    ("local_cooldown_jae", 0x3C3EBAF, 0x87, 0x83),               # ja 0x3c3f058 -> jae
    ("global_cooldown_jae", 0x3C3EC2D, 0x87, 0x83),              # ja 0x3c3f083 -> jae
    ("register_jail_flag_inverted", 0x3C3F022, 0x00, 0x01),      # cmpb $0x0,0x20(%rsp) -> $0x1
)

SEEN = set()


def addr(b):
    return bytes([b]) * 20


def V(owner, signer, ip=None, comm=100, dis=0, name="val", desc="desc", reg=T0, last=EPOCH, total=0,
      row=True):
    return dict(owner=owner, signer=signer, ip=ip or (8, 8, 8, owner & 0x7F), comm=comm, dis=dis, name=name,
                desc=desc, reg=reg, last=last, total=total, row=row)


def base(**kw):
    c = dict(vals=[V(0x31, 0x91), V(0x41, 0xA1), V(0x51, 0xB1)], retired=[], jailed=[], until=[], exempt=[],
             rounds=[5, 9], local=300.0, glob=300.0, lsc=EPOCH, now=NOW, owner=0x31, skip=1, patch={},
             profile=None)
    c.update(kw)
    return c


def secs_before(t, s):
    days, rem = divmod(t[1] - s, 86_400)
    return (t[0] + days, rem, t[2])


def cases():
    out = []

    def ch(name, **kw):
        out.append(("change", name, base(**kw)))

    def un(name, **kw):
        out.append(("unregister", name, base(**kw)))

    def rg(name, **kw):
        out.append(("register", name, base(**kw)))

    long = "n" * 101
    # change arm: text, commission and flag fields (no clocks)
    ch("name_only", patch=dict(name="renamed"))
    ch("description_only", patch=dict(desc="new description"))
    ch("name_and_description", patch=dict(name="x", desc="y"))
    ch("name_50", patch=dict(name="m" * 50))
    ch("name_51", patch=dict(name="m" * 51))
    ch("name_100", patch=dict(name="m" * 100))
    ch("name_101", patch=dict(name=long))
    ch("name_empty", patch=dict(name=""))
    ch("description_1000", patch=dict(desc="d" * 1000))
    ch("description_1001", patch=dict(desc="d" * 1001))
    ch("description_empty", patch=dict(desc=""))
    ch("commission_decrease", patch=dict(comm=50))
    ch("commission_increase_to_100", vals=[V(0x31, 0x91, comm=40), V(0x41, 0xA1)], patch=dict(comm=100))
    ch("commission_increase_to_101", patch=dict(comm=101))
    ch("commission_10000_from_10000", vals=[V(0x31, 0x91, comm=10000), V(0x41, 0xA1)], patch=dict(comm=10000))
    ch("commission_10001", patch=dict(comm=10001))
    ch("commission_ceiling", patch=dict(comm=0xCCCCCCCCCCCCCCB))
    ch("commission_over_ceiling", patch=dict(comm=0xCCCCCCCCCCCCCCC))
    ch("commission_over_ceiling_unknown", owner=0x61, patch=dict(comm=0xCCCCCCCCCCCCCCC))
    ch("disable_set", patch=dict(dis=1))
    ch("disable_clear", vals=[V(0x31, 0x91, dis=1), V(0x41, 0xA1)], patch=dict(dis=0))
    ch("empty_patch", patch={})
    ch("unknown_validator", owner=0x61, patch=dict(name="x"))
    ch("missing_time_row_name_only", vals=[V(0x31, 0x91, row=False), V(0x41, 0xA1)], patch=dict(name="x"))
    # change arm: IP and signer, clocks, jail and retirement
    ch("ip_change_jail", skip=0, patch=dict(ip=(9, 9, 9, 9)))
    ch("ip_change_skip_jail", skip=1, patch=dict(ip=(9, 9, 9, 9)))
    ch("ip_same_value_jail", skip=0, patch=dict(ip=(8, 8, 8, 0x31)))
    ch("ip_private", patch=dict(ip=(10, 0, 0, 1)))
    ch("ip_private_exempt", exempt=[0x31], patch=dict(ip=(10, 0, 0, 1)))
    ch("ip_used_by_other", patch=dict(ip=(8, 8, 8, 0x41)))
    ch("signer_change", patch=dict(signer=0x98))
    ch("signer_change_no_history", rounds=[], patch=dict(signer=0x98))
    ch("signer_same_value", patch=dict(signer=0x91))
    ch("signer_used_by_other", patch=dict(signer=0xA1))
    ch("signer_is_other_owner", patch=dict(signer=0x41))
    ch("other_signer_is_owner", vals=[V(0x31, 0x91), V(0x41, 0x31)], patch=dict(name="x"))
    ch("signer_retired", retired=[(0x97, 4, 0x71)], patch=dict(signer=0x97))
    ch("signer_and_ip_jail", skip=0, patch=dict(signer=0x98, ip=(9, 9, 9, 9)))
    ch("all_fields", skip=0, patch=dict(name="all", desc="fields", comm=7, dis=1, signer=0x98, ip=(9, 9, 9, 9)))
    ch("local_cooldown_active", vals=[V(0x31, 0x91, last=secs_before(NOW, 299)), V(0x41, 0xA1)],
       patch=dict(ip=(9, 9, 9, 9)))
    ch("local_cooldown_boundary", vals=[V(0x31, 0x91, last=secs_before(NOW, 300)), V(0x41, 0xA1)],
       patch=dict(ip=(9, 9, 9, 9)))
    ch("local_cooldown_fraction", local=300.25,
       vals=[V(0x31, 0x91, last=(NOW[0], NOW[1] - 301, 750_000_500)), V(0x41, 0xA1)], patch=dict(signer=0x98))
    ch("local_cooldown_fraction_early", local=300.25,
       vals=[V(0x31, 0x91, last=(NOW[0], NOW[1] - 301, 750_000_501)), V(0x41, 0xA1)], patch=dict(signer=0x98))
    ch("global_cooldown_active", lsc=secs_before(NOW, 1), patch=dict(signer=0x98))
    ch("global_cooldown_boundary", lsc=secs_before(NOW, 300), patch=dict(signer=0x98))
    ch("both_cooldowns_active", lsc=secs_before(NOW, 1),
       vals=[V(0x31, 0x91, last=secs_before(NOW, 1)), V(0x41, 0xA1)], patch=dict(signer=0x98))
    ch("zero_cooldowns", local=0.0, glob=0.0, lsc=NOW, vals=[V(0x31, 0x91, last=NOW), V(0x41, 0xA1)],
       patch=dict(ip=(9, 9, 9, 9)))
    ch("missing_time_row_ip", vals=[V(0x31, 0x91, row=False), V(0x41, 0xA1)], patch=dict(ip=(9, 9, 9, 9)))
    ch("missing_time_row_signer", vals=[V(0x31, 0x91, row=False), V(0x41, 0xA1)], patch=dict(signer=0x98))
    ch("name_error_before_clock", lsc=secs_before(NOW, 1), patch=dict(name=long, signer=0x98))
    ch("profile_error_before_clock", lsc=secs_before(NOW, 1), patch=dict(ip=(8, 8, 8, 0x41)))
    ch("protected_signer_change_blocked", exempt=[0x31, 0x41], jailed=[0xA1], patch=dict(signer=0x98))
    ch("protected_signer_change_allowed", exempt=[0x31, 0x41], patch=dict(signer=0x98))
    ch("protected_retired_owner_blocks", exempt=[0x31, 0x41], retired=[(0x97, 4, 0x41)],
       patch=dict(signer=0x98))
    ch("protected_ip_jail_blocked", exempt=[0x31, 0x41], jailed=[0xA1], skip=0, patch=dict(ip=(9, 9, 9, 9)))
    ch("protected_ip_jail_allowed", exempt=[0x31, 0x41], skip=0, patch=dict(ip=(9, 9, 9, 9)))
    ch("unprotected_ignores_jailed_peer", exempt=[0x41, 0x51], jailed=[0xA1], patch=dict(signer=0x98))
    ch("jail_keeps_deadline", skip=0, until=[(0x91, (739_100, 0, 0))], jailed=[0x91],
       patch=dict(ip=(9, 9, 9, 9)))
    ch("retire_already_jailed_signer", jailed=[0x91], patch=dict(signer=0x98))
    # unregister arm
    un("unregister")
    un("unregister_middle", owner=0x41)
    un("unregister_last_validator", vals=[V(0x31, 0x91)])
    un("unregister_with_delegation", vals=[V(0x31, 0x91, total=1), V(0x41, 0xA1)])
    un("unregister_with_max_delegation", vals=[V(0x31, 0x91, total=(1 << 64) - 1), V(0x41, 0xA1)])
    un("unregister_unknown", owner=0x61)
    un("unregister_missing_time_row", vals=[V(0x31, 0x91, row=False), V(0x41, 0xA1)])
    un("unregister_no_history", rounds=[])
    un("unregister_signer_jailed", jailed=[0x91])
    un("unregister_signer_already_retired", retired=[(0x91, 2, 0x71)])
    un("unregister_keeps_other_retired", retired=[(0x97, 4, 0x71)])
    un("unregister_protected", exempt=[0x31])
    un("unregister_ignores_cooldowns", lsc=NOW, vals=[V(0x31, 0x91, last=NOW), V(0x41, 0xA1)])
    # register arm
    rg("register", owner=0x61, profile=dict(signer=0xC1, ip=(8, 8, 4, 4)))
    rg("register_jail", owner=0x61, skip=0, profile=dict(signer=0xC1, ip=(8, 8, 4, 4)))
    rg("register_first", owner=0x61, vals=[], profile=dict(signer=0xC1, ip=(8, 8, 4, 4)))
    rg("register_low_key", owner=0x21, profile=dict(signer=0xC1, ip=(8, 8, 4, 4)))
    rg("register_duplicate", owner=0x31, profile=dict(signer=0x91, ip=(8, 8, 8, 0x31)))
    rg("register_ip_used", owner=0x61, profile=dict(signer=0xC1, ip=(8, 8, 8, 0x41)))
    rg("register_signer_used", owner=0x61, profile=dict(signer=0xA1, ip=(8, 8, 4, 4)))
    rg("register_signer_retired", owner=0x61, retired=[(0xC1, 3, 0x71)], profile=dict(signer=0xC1, ip=(8, 8, 4, 4)))
    rg("register_private_ip", owner=0x61, profile=dict(signer=0xC1, ip=(192, 168, 1, 1)))
    rg("register_private_ip_exempt", owner=0x61, exempt=[0x61], profile=dict(signer=0xC1, ip=(192, 168, 1, 1)))
    rg("register_commission_10001", owner=0x61, profile=dict(signer=0xC1, ip=(8, 8, 4, 4), comm=10001))
    rg("register_commission_10000", owner=0x61, profile=dict(signer=0xC1, ip=(8, 8, 4, 4), comm=10000))
    rg("register_name_51", owner=0x61, profile=dict(signer=0xC1, ip=(8, 8, 4, 4), name="r" * 51))
    rg("register_protected_jail_blocked", owner=0x61, skip=0, exempt=[0x61, 0x41], jailed=[0xA1],
       profile=dict(signer=0xC1, ip=(8, 8, 4, 4)))
    rg("register_over_stale_time_row", owner=0x61, profile=dict(signer=0xC1, ip=(8, 8, 4, 4)),
       stale_row=(0x61, (737_000, 1, 2), (737_500, 3, 4)))
    return out


# ---------------------------------------------------------------- fixtures and readback

def string(h, text):
    data = text.encode()
    ptr = h.alloc(max(len(data), 1)) if data else 1
    if data:
        h.m.memory.put_bytes(ptr, data)
    return struct.pack("<QQQ", len(data), ptr, len(data))


def profile_bytes(h, p):
    return (string(h, p["name"]) + string(h, p["desc"]) + struct.pack("<Q", p["comm"]) + bytes(p["ip"])
            + addr(p["signer"]) + bytes([p["dis"]]) + bytes(7))


class Harness:
    def __init__(self, image, patches):
        m = Machine(image, patches=patches)
        if not patches:
            m.seen = SEEN
        m.step_limit = 5_000_000
        m.memory.statics.update(image.relative())
        m.memory.statics[0x64F01D8] = 0
        m.memory.statics[0x64DFB50] = jb.FAKE_MEMCMP
        m.slots[jb.FAKE_MEMCMP] = jb.memcmp
        m.memory.statics[0x64DF568] = m.memory.statics[0x64DF508] = jb.FAKE_MEMMOVE
        m.slots[jb.FAKE_MEMMOVE] = jb.memmove
        m.slots[0x635DE30] = lambda mach: None
        self.sizes = {}
        m.slots[0x6355830] = self.malloc
        m.slots[0x635A7A0] = self.realloc
        m.real = frozenset(REAL)
        self.m = m
        self.alloc = jb.Bump(HEAP_BASE + 0x1000)

    def malloc(self, m):
        at = self.alloc(m.regs[RDI])
        self.sizes[at] = m.regs[RDI]
        m.memory.put_bytes(at, bytes(m.regs[RDI]))
        m.regs[RAX] = at

    def realloc(self, m):
        old, size = m.regs[RDI], m.regs[RSI]
        new = self.alloc(size)
        m.memory.put_bytes(new, bytes(size))
        m.memory.copy(new, old, min(self.sizes.get(old, size), size))
        self.sizes[new] = size
        m.regs[RAX] = new

    def ring(self, rows, stride, spare=4, head=0):
        cap = len(rows) + spare
        return jb.ring(self.m, self.alloc, rows, stride, cap, head % cap)

    def read_ring(self, header, stride):
        assert self.m.memory.read(header, 8) != MIN, "map at %#x became a B-tree" % header
        return jb.read_ring(self.m, header, stride)

    def read_string(self, at):
        cap, ptr, n = struct.unpack("<QQQ", self.m.memory.bytes_at(at, 24))
        return self.m.memory.bytes_at(ptr, n).decode() if n else ""


def build(h, c, kind):
    m, mem = h.m, h.m.memory
    exempt = sorted(addr(b) for b in c["exempt"])
    root = jb.set_leaf(m, h.alloc, exempt) if exempt else 0
    desc = h.alloc(32)
    mem.put_bytes(desc, struct.pack("<QQQQ", root, 0, len(exempt), 0))
    chains = []

    def protected(mach):
        chains.append(mach.regs[RDI] & 0xFF)
        mach.regs[RAX] = desc
    m.slots[0x46F3FC0] = protected

    st = h.alloc(0x400)
    mem.put_bytes(st, bytes(0x400))
    vals = sorted(c["vals"], key=lambda v: v["owner"])
    head = 2 if len(vals) > 1 else 0          # wrapped rings: the sorted rows start mid-buffer
    mem.put_bytes(st + 0x10, h.ring([addr(v["owner"]) + bytes(20) for v in vals], 0x28, head=head))
    mem.put_bytes(st + 0xD0, h.ring([addr(v["owner"]) + bytes(4) + profile_bytes(h, v) for v in vals], 0x70,
                                    head=head))
    mem.put_bytes(st + 0x110, h.ring([addr(v["owner"]) + bytes(4) + bytes(32) + struct.pack("<Q", v["total"])
                                      for v in vals], 0x40))
    times = [(v["owner"], v["reg"], v["last"]) for v in vals if v["row"]]
    if c.get("stale_row"):
        times = sorted(times + [c["stale_row"]])
    mem.put_bytes(st + 0x288, h.ring([addr(o) + jb.time_bytes(r) + jb.time_bytes(t) + bytes(4)
                                      for o, r, t in times], 0x30))
    jailed = sorted(addr(b) for b in c["jailed"])
    mem.put_bytes(st + 0x180, struct.pack("<QQQ", jb.set_leaf(m, h.alloc, jailed) if jailed else 0, 0,
                                          len(jailed)))
    mem.put_bytes(st + 0x1A8, h.ring([addr(k) + jb.time_bytes(t) for k, t in sorted(c["until"])], 0x20))
    mem.put_bytes(st + 0x1C8, h.ring([], 0x20))
    mem.put_bytes(st + 0x1E8, h.ring([addr(s) + bytes(4) + struct.pack("<Q", r) + addr(o) + bytes(4)
                                      for s, r, o in sorted(c["retired"])], 0x38))
    mem.put_bytes(st + 0x48, h.ring([struct.pack("<Q", r) + bytes(0x48) for r in c["rounds"]], 0x50))
    mem.put_bytes(st + 0x340, struct.pack("<dd", c["glob"], c["local"]))
    mem.put_bytes(st + 0x350, jb.time_bytes(c["lsc"]))

    now = h.alloc(16)
    mem.put_bytes(now, jb.time_bytes(c["now"]))
    user = h.alloc(32)
    mem.put_bytes(user, addr(c["owner"]))
    act = h.alloc(0x68)
    if kind == "change":
        p = c["patch"]
        a = struct.pack("<QB7xQ", MIN, "comm" in p, p.get("comm", 0))
        for f in ("name", "desc"):
            a += string(h, p[f]) if f in p else struct.pack("<QQQ", MIN, 0, 0)
        a += bytes([1]) + bytes(p["ip"]) if "ip" in p else bytes(5)
        a += bytes([c["skip"]])
        a += bytes([1]) + addr(p["signer"]) if "signer" in p else bytes(21)
        a += bytes([p.get("dis", 2)]) + bytes(4)
    elif kind == "unregister":
        a = struct.pack("<Q", MIN + 1) + bytes(0x60)
    else:
        p = {**dict(name="newval", desc="new validator", comm=100, dis=0), **c["profile"]}
        a = profile_bytes(h, p) + struct.pack("<Q", 0) + bytes([c["skip"]]) + bytes(7)
    assert len(a) == 0x68, len(a)
    mem.put_bytes(act, a)
    out = h.alloc(0x70)
    mem.put_bytes(out, bytes(0x70))
    return st, out, dict(rdi=out, rsi=st, rdx=CHAIN, rcx=now, r8=user, r9=act), chains


def tfmt(t):
    return "%d.%d.%d" % t


def post(h, st):
    mem = h.m.memory
    vals = []
    for row in h.read_ring(st + 0xD0, 0x70):
        p = 0x18
        vals.append("%02x:%02x:%s:%d:%d:%s:%s" % (
            row[0], row[p + 0x3C], ".".join(str(x) for x in row[p + 0x38:p + 0x3C]),
            struct.unpack_from("<Q", row, p + 0x30)[0], row[p + 0x50],
            enc(h.read_string(h_row_addr(h, st + 0xD0, 0x70, row) + p)),
            enc(h.read_string(h_row_addr(h, st + 0xD0, 0x70, row) + p + 0x18))))
        assert row[:20] == addr(row[0]) and row[p + 0x3C:p + 0x50] == addr(row[p + 0x3C])
    active = [r[0] for r in h.read_ring(st + 0x10, 0x28)]
    times = []
    for r in h.read_ring(st + 0x288, 0x30):
        assert r[0x2C] == 0, "time row flag %#x" % r[0x2C]
        times.append("%02x@%s@%s" % (r[0], tfmt(jb.read_time(r[20:32])), tfmt(jb.read_time(r[32:44]))))
    root, height, n = struct.unpack("<QQQ", mem.bytes_at(st + 0x180, 24))
    jailed = []
    if n:
        assert height == 0
        jailed = [k[0] for k in jb.read_set_leaf(h.m, root)]
        assert len(jailed) == n
    until = ["%02x@%s" % (r[0], tfmt(jb.read_time(r[20:32]))) for r in h.read_ring(st + 0x1A8, 0x20)]
    retired = []
    for r in h.read_ring(st + 0x1E8, 0x38):
        assert r[:20] == addr(r[0]) and r[0x20:0x34] == addr(r[0x20])
        retired.append("%02x:%d:%02x" % (r[0], struct.unpack_from("<Q", r, 0x18)[0], r[0x20]))
    lsc = jb.read_time(mem.bytes_at(st + 0x350, 12))
    return ";".join([
        "vals=" + ("+".join(vals) or "-"),
        "active=" + ("+".join("%02x" % k for k in active) or "-"),
        "times=" + ("+".join(times) or "-"),
        "lsc=" + tfmt(lsc),
        "jailed=" + ("+".join("%02x" % k for k in jailed) or "-"),
        "until=" + ("+".join(until) or "-"),
        "retired=" + ("+".join(retired) or "-"),
    ])


def h_row_addr(h, header, stride, row):
    cap, buf, head, n = struct.unpack("<QQQQ", h.m.memory.bytes_at(header, 32))
    for i in range(n):
        at = buf + ((head + i) % cap) * stride
        if h.m.memory.bytes_at(at, 20) == row[:20]:
            return at
    raise AssertionError("row not found")


def enc(text):
    """Strings in vectors: literal, or c*N for N repetitions of one character."""
    if len(text) > 8 and text == text[0] * len(text):
        return "%s*%d" % (text[0], len(text))
    return text or "~"


def fmt_inputs(c, kind):
    vals = "+".join("%02x:%02x:%s:%d:%d:%s:%s:%s:%s:%d:%d" % (
        v["owner"], v["signer"], ".".join(map(str, v["ip"])), v["comm"], v["dis"], enc(v["name"]),
        enc(v["desc"]), tfmt(v["reg"]), tfmt(v["last"]), v["total"], v["row"]) for v in c["vals"]) or "-"
    parts = ["owner=%02x" % c["owner"], "now=" + tfmt(c["now"]), "local=%r" % c["local"],
             "global=%r" % c["glob"], "lsc=" + tfmt(c["lsc"]), "vals=" + vals,
             "retired=" + ("+".join("%02x:%d:%02x" % r for r in sorted(c["retired"])) or "-"),
             "jailed=" + ("+".join("%02x" % k for k in sorted(c["jailed"])) or "-"),
             "until=" + ("+".join("%02x@%s" % (k, tfmt(t)) for k, t in sorted(c["until"])) or "-"),
             "exempt=" + ("+".join("%02x" % k for k in sorted(c["exempt"])) or "-"),
             "rounds=" + ("+".join(map(str, c["rounds"])) or "-"), "skip=%d" % c["skip"]]
    if kind == "change":
        p = c["patch"]
        items = []
        for f in ("name", "desc", "comm", "dis", "ip", "signer"):
            if f in p:
                v = p[f]
                v = enc(v) if f in ("name", "desc") else ".".join(map(str, v)) if f == "ip" else (
                    "%02x" % v if f == "signer" else str(v))
                items.append("%s:%s" % (f, v))
        parts.append("patch=" + (",".join(items) or "-"))
    if kind == "register":
        p = {**dict(name="newval", desc="new validator", comm=100, dis=0), **c["profile"]}
        parts.append("profile=%02x:%s:%d:%d:%s:%s" % (p["signer"], ".".join(map(str, p["ip"])), p["comm"],
                                                       p["dis"], enc(p["name"]), enc(p["desc"])))
        if c.get("stale_row"):
            o, r, t = c["stale_row"]
            parts.append("stale_row=%02x@%s@%s" % (o, tfmt(r), tfmt(t)))
    return ";".join(parts)


def run_case(image, kind, c, patches=None):
    h = Harness(image, patches)
    st, out, args, chains = build(h, c, kind)
    regs = {RDI: args["rdi"], RSI: args["rsi"], RDX: args["rdx"], RCX: args["rcx"], R8: args["r8"],
            R9: args["r9"]}
    if h.m.run(BODY[0], regs) != out:
        raise Halt("return value is not the output pointer")
    assert all(ch == CHAIN for ch in chains), chains
    return "%#x" % h.m.memory.read(out, 2), post(h, st)


def derive(image, patches=None):
    lines = [HEADER]
    for kind, name, c in cases():
        try:
            status, after = run_case(image, kind, c, patches)
        except (Halt, AssertionError) as error:
            if not patches:
                raise
            status, after = "halt", str(error).replace("\t", " ")
        lines.append("\t".join([kind, name, fmt_inputs(c, kind), status, after]))
    return "\n".join(lines) + "\n"


def check_static(image):
    if image.exact_fde(BODY[0]) != BODY:
        raise SystemExit("FAIL: lifecycle FDE is not %#x..%#x" % BODY)
    rel = image.relative()
    for slot, target in ((0x64E7F10, BODY[0]), (0x64E9650, 0x469B540), (0x64E7E88, 0x3D66200),
                         (0x64E7F00, 0x3C377B0), (0x64E5BE8, 0x46F3FC0),
                         (0x64E4F48, 0x3C3F5A0)):
        if rel.get(slot) != target:
            raise SystemExit("FAIL: slot %#x is not RELATIVE to %#x" % (slot, target))
    for start in REAL:
        image.exact_fde(start)
    rows = {r.va: r for r in decode_range(image, *BODY)}
    for name, va, old, _ in CONTROLS:
        at = max(s for s in rows if s <= va)
        if rows[at].data[va - at] != old:
            raise SystemExit("FAIL: control %s byte at %#x is not %#x" % (name, va, old))
    return len(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image()
    count = check_static(image)
    text = derive(image)
    if args.write:
        VECTORS.write_text(text)
    elif VECTORS.read_text() != text:
        raise SystemExit("FAIL: vectors.tsv differs from the derived table")
    body = [line.split("\t") for line in text.splitlines()[1:]]
    seen_body = sum(1 for va in SEEN if BODY[0] <= va < BODY[1])
    funcs = sorted({s for s in REAL if any(s <= va < image.exact_fde(s)[1] for va in SEEN)})
    statuses = {}
    for row in body:
        statuses[row[3]] = statuses.get(row[3], 0) + 1
    print("target %s" % SHA256)
    print("cases %d (%s); statuses %s" % (len(body), ", ".join(
        "%s %d" % (k, sum(1 for r in body if r[0] == k)) for k in ("change", "unregister", "register")),
        ", ".join("%s x%d" % kv for kv in sorted(statuses.items()))))
    print("body instructions executed %d of %d; real callees entered %d of %d" % (
        seen_body, count, len(funcs), len(REAL)))
    for name, va, old, new in CONTROLS:
        changed = sum(1 for a, b in zip(text.splitlines(), derive(image, {va: new}).splitlines()) if a != b)
        if not changed:
            raise SystemExit("FAIL: control %s left the table unchanged" % name)
        print("control %-32s %#x %#04x -> %#04x: %d rows changed" % (name, va, old, new, changed))
    print("controls detected %d/%d" % (len(CONTROLS), len(CONTROLS)))
    print("vectors.tsv %s" % ("written" if args.write else "matches"))


if __name__ == "__main__":
    main()
