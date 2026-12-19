#!/usr/bin/env python3
"""RE-012 #3911: the #115 external tx builder 0x29f7780 runs the same count step as 0x29f7280.

Target: Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The captured binary is never executed. tools/x86_115.py interprets the bytes of the
`consensus network` builder 0x29f7280 and of the `consensus external tx` builder 0x29f7780
from entry to return. Every callee is a recording stub: the two registry entry helpers
(0x2db50f0, 0x2423f70) hand back one count cell this script owns, the spawn helpers record
the built future, and the drop helpers record their calls. Capstone reads the static facts:
the two count steps, the server's arm 0 and arm 1 blocks, and the acceptor's IPv4 test.

Default mode re-derives facts.tsv, vectors.tsv and controls.tsv and fails on any difference.
--write regenerates them.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import struct
import sys
from pathlib import Path

import capstone
import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
U64 = (1 << 64) - 1

# Linked addresses (ELF VAs).
ENTRY_HELPER, INSERT_HELPER = 0x2DB50F0, 0x2423F70
SPAWN_LOCATION = 0x6443FF0  # node/src/consensus/server.rs Location passed in rsi
MEMCPY_SLOT = 0x64DF508  # imported memcpy, no RELATIVE record
LOCK_SLOW, UNLOCK_SLOW = 0x64E01F8, 0x64E0F38
ARC_SLOW = (0x64E6F20, 0x64E6F38, 0x64E6F40)
DEALLOC_SLOT, ABORT_SLOT = 0x64DF4A0, 0x64DF4C0
SERVER, SERVER_END = 0x2AFA140, 0x2AFAE1E
ACCEPT, ACCEPT_END = 0x2CC02D0, 0x2CC111B
SELECT = 0x2CDE180  # select! poll over the three listener states
DISPATCH_TABLE = 0x604384
NODE_IP_CHECK = 0x4F0E050

BUILDERS = {
    # name: entry, FDE end, SocketAddr offset in the input, registry and Arc fields,
    # flag byte, spawn helper, drop helpers on the reject path, future base and field offsets.
    "network": dict(entry=0x29F7280, end=0x29F7780, addr=0xD8, registry=0x128, arc=0x120,
                    flag=0x140, spawn=0x2B13A30, drops=(0x29F2BA0, 0x29F2A90, 0x29EEED0),
                    extra_arc=0xB0, dealloc=0x98, frame=0x518, future_port=0x390,
                    future_registry=0x138, listener_port=4003),
    "external_tx": dict(entry=0x29F7780, end=0x29F7C0E, addr=0x98, registry=0x118, arc=0x110,
                        flag=0x130, spawn=0x2B13C40, drops=(0x29F2BA0, 0x29F2580, 0x29EEED0),
                        extra_arc=None, dealloc=None, frame=0x508, future_port=0x380,
                        future_registry=0x128, listener_port=3998),
}

INPUT = x.HEAP_BASE + 0x1000
REGISTRY = x.HEAP_BASE + 0x2000  # ArcInner: strong +0, weak +8, lock byte +0x10, map +0x18
ARC_A = x.HEAP_BASE + 0x3000
ARC_B = x.HEAP_BASE + 0x3100
COUNT = x.HEAP_BASE + 0x4000
TASK = x.HEAP_BASE + 0x5000
MEMCPY_MARK = x.MARK_BASE + 0x700
SLOW_MARK = x.MARK_BASE + 0x710
STRONG = 5
PEER_PORT = 0xC0DE  # the peer's own port, which the key must not carry


class Mismatch(Exception):
    pass


def require(cond, what):
    if not cond:
        raise Mismatch(what)


# ---------------------------------------------------------------- local decode
# When this packet was written tools/x86_115.py (digest pinned by RE-003) had no
# `lock cmpxchg r/m8, r8` (f0 [41] 0f b0), the lock and unlock fast paths of both builders, and this
# file re-decoded such a site as the 0f b1 form the shared decoder models, narrowed to byte width.
# Since e8c0cda104 (RE-011 #3922) the shared decoder decodes 0f b0 itself, at any prefix. The packet
# still admits only the audited form: every 0f b0 instruction the shared decoder returns must be
# `lock cmpxchg r/m8, cl` (no REX or REX.B), must equal the former local decoding, and is recorded
# in facts.tsv. Any other 0f b0 form, and anything the shared decoder refuses, is a Mismatch.
SHARED_DECODE = x.decode
LOCAL_SITES = {}


def decode_local(read, va):
    raw = bytes(read(va, 16))
    try:
        row = SHARED_DECODE(read, va)
    except x.EvidenceError:
        raise Mismatch("undecodable form at %#x: %s" % (va, raw[:6].hex()))
    p = 0
    while raw[p] in (0x66, 0xF2, 0xF3, 0xF0, 0x2E):
        p += 1
    prefixes = raw[:p]
    rex = raw[p] if 0x40 <= raw[p] <= 0x4F else 0
    p += 1 if rex else 0
    if raw[p:p + 2] != b"\x0f\xb0":
        return row
    require(prefixes == b"\xf0" and rex in (0, 0x41), "undecodable form at %#x: %s" % (va, raw[:6].hex()))
    sub = raw[:p + 1] + b"\xb1" + raw[p + 2:]
    local = SHARED_DECODE(lambda at, count: sub[at - va:at - va + count], va)
    require(local.op == "cmpxchg" and local.b == ("r", x.RCX), "byte cmpxchg source must be cl")
    local.width = 1
    require((row.size, row.op, row.width, row.a, row.b, row.target)
            == (local.size, local.op, local.width, local.a, local.b, local.target),
            "shared decoding of %#x differs from the audited local decoding" % va)
    LOCAL_SITES[va] = raw[:row.size].hex()
    return row


class LocalForms:
    def __enter__(self):
        x.decode = decode_local

    def __exit__(self, *exc):
        x.decode = SHARED_DECODE


# ---------------------------------------------------------------- emulation
def sockaddr(ip, peer_port):
    """Rust SocketAddr bytes as both builders read them: tag word at +0; V4 address at +2 and
    port at +6; V6 address at +4..+0x14 (the 16 bytes the V6 key copies)."""
    out = bytearray(0x20)
    if ip.version == 4:
        struct.pack_into("<H", out, 0, 0)
        out[2:6] = ip.packed
        struct.pack_into("<H", out, 6, peer_port)
        out[8:0x20] = bytes(range(0x40, 0x58))  # inactive V4 tail, never read as address
    else:
        struct.pack_into("<H", out, 0, 1)
        out[2:4] = b"\x00\x00"
        out[4:0x14] = ip.packed
        struct.pack_into("<HII", out, 0x14, peer_port, 0, 0)
        out[0x1E:0x20] = b"\x00\x00"
    return bytes(out)


class Run:
    def __init__(self, img, spec, case, patches=None):
        self.spec, self.case = spec, case
        self.events, self.key, self.future, self.entry_out = [], None, None, None
        m = x.Machine(img, patches)
        m.memory.statics[MEMCPY_SLOT] = MEMCPY_MARK
        for slot in (LOCK_SLOW, UNLOCK_SLOW, DEALLOC_SLOT, ABORT_SLOT) + ARC_SLOW:
            m.memory.statics[slot] = SLOW_MARK
        m.slots[MEMCPY_MARK] = self.on_memcpy
        m.slots[SLOW_MARK] = self.on_unexpected
        m.calls[ENTRY_HELPER] = self.on_entry
        m.calls[INSERT_HELPER] = self.on_insert
        m.calls[spec["spawn"]] = self.on_spawn
        for target in spec["drops"]:
            m.calls[target] = lambda cpu, t=target: self.events.append("drop:%x" % t)
        m.memory.reset()
        self.m = m

    def on_unexpected(self, cpu):
        raise x.Panicked("slow path, Arc release or panic slot reached")

    def on_memcpy(self, cpu):
        r = cpu.regs
        cpu.memory.copy(r[x.RDI], r[x.RSI], r[x.RDX])
        cpu.regs[x.RAX] = r[x.RDI]

    def on_entry(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == REGISTRY + 0x18, "entry helper map pointer")
        require(mem.read(REGISTRY + 0x10, 1) == 1, "entry helper runs under the registry lock")
        self.key = mem.bytes_at(r[x.RDX], 0x14)
        self.entry_out = r[x.RDI]
        mem.put_bytes(r[x.RDI], b"ENTRYOUT")
        self.events.append("entry")

    def on_insert(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RDI] == self.entry_out and mem.bytes_at(r[x.RDI], 8) == b"ENTRYOUT",
                "insert helper takes the entry helper's output")
        require(mem.read(REGISTRY + 0x10, 1) == 1, "insert helper runs under the registry lock")
        cpu.regs[x.RAX] = COUNT
        self.events.append("insert")

    def on_spawn(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == SPAWN_LOCATION, "spawn Location")
        require(mem.read(REGISTRY + 0x10, 1) == 0, "spawn runs after the unlock")
        base, port_at = r[x.RDI], self.spec["future_port"]
        self.future = dict(
            stream=mem.bytes_at(base, 0x98),
            addr=mem.bytes_at(base + self.spec["addr"], 0x20),
            registry=mem.read(base + self.spec["future_registry"], 8),
            port=mem.read(base + port_at, 2),
            flag=mem.read(base + port_at + 2, 1),
            variant=mem.read(base + port_at + 3, 1),
            key_addr=mem.bytes_at(base + port_at + 4, 16),
            state=mem.read(base + port_at + 0x14, 1),
        )
        mem.write(TASK, 8, 0xCC)
        cpu.regs[x.RAX] = TASK
        self.events.append("spawn")

    def go(self):
        spec, case, mem = self.spec, self.case, self.m.memory
        stream = bytes((0x10 + i) & 0xFF for i in range(0x98))
        stream = stream[:0x90] + struct.pack("<H", case["stream_port"]) + stream[0x92:]
        blob = bytearray(bytes((0x80 + i) & 0xFF for i in range(0x150)))
        blob[0:0x98] = stream
        blob[spec["addr"]:spec["addr"] + 0x20] = sockaddr(case["ip"], PEER_PORT)
        struct.pack_into("<Q", blob, spec["registry"], REGISTRY)
        struct.pack_into("<Q", blob, spec["arc"], ARC_A)
        if spec["extra_arc"] is not None:
            struct.pack_into("<Q", blob, spec["extra_arc"], ARC_B)
            struct.pack_into("<Q", blob, spec["dealloc"], 0)  # empty buffer: no deallocation
        blob[spec["flag"]] = 0x5A
        self.input = bytes(blob)
        mem.put_bytes(INPUT, self.input)
        mem.put_bytes(REGISTRY, struct.pack("<QQ", STRONG, 1) + b"\x00" * 0x28)
        mem.write(ARC_A, 8, STRONG)
        mem.write(ARC_B, 8, STRONG)
        mem.write(COUNT, 8, case["count"])
        mem.write(TASK, 8, 0)
        with LocalForms():
            self.m.run(spec["entry"], {x.RDI: INPUT})
        return self.summary()

    def summary(self):
        mem, spec = self.m.memory, self.spec
        require(self.key is not None and self.events[:2] == ["entry", "insert"], "count step reached")
        require(mem.read(REGISTRY + 0x10, 1) == 0, "registry unlocked on return")
        variant = self.key[0]
        width = 4 if variant == 0 else 16
        out = dict(outcome="admitted" if "spawn" in self.events else "rejected",
                   count_out=mem.read(COUNT, 8), variant=variant,
                   key_addr=self.key[1:1 + width].hex(), key_port=struct.unpack_from("<H", self.key, 0x12)[0],
                   untouched=self.key[1 + width:0x12].hex() == "a5" * (0x11 - width),
                   arcs=(mem.read(REGISTRY, 8), mem.read(ARC_A, 8), mem.read(ARC_B, 8)),
                   events=",".join(self.events[2:]))
        if out["outcome"] == "admitted":
            f = self.future
            require(f["stream"] == self.input[:0x98], "future +0x00..+0x98 is the input stream")
            require(f["addr"] == self.input[spec["addr"]:spec["addr"] + 0x20],
                    "the future holds the peer SocketAddr at the input offset")
            require(f["registry"] == REGISTRY, "future holds the shared registry")
            require(f["port"] == out["key_port"] and f["variant"] == variant
                    and f["key_addr"][:width].hex() == out["key_addr"], "future key fields equal the count key")
            require(f["state"] == 0, "future state byte is unresumed")
            require(mem.read(TASK, 8) == 0x84, "JoinHandle released on the fast path")
            out["future_flag"] = f["flag"]
        return out


def address_text(ip):
    # Keep the frozen IPv6 hexadecimal spelling on Python versions that
    # render the mapped suffix in dotted decimal.
    if ip.version == 6 and ip.ipv4_mapped is not None:
        high, low = struct.unpack(">HH", ip.packed[-4:])
        return f"::ffff:{high:x}:{low:x}"
    return str(ip)


def ip_cases():
    v4 = ipaddress.IPv4Address
    v6 = ipaddress.IPv6Address
    other, loop = v4("192.0.2.10"), v4("127.0.0.1")
    rows = [(other, c) for c in (0, 1, 2, 3, U64 - 1, U64)]
    rows += [(loop, c) for c in (0, 1, 2, 3, U64)]
    rows += [(v4("127.0.0.2"), 2), (v4("1.0.0.127"), 2)]
    rows += [(v6("::1"), 0), (v6("::1"), 1), (v6("::1"), 2),
             (v6("7f00:1::"), 2), (v6("::ffff:127.0.0.1"), 2), (v6("2001:db8::1"), U64)]
    return rows


def cases():
    for name, spec in BUILDERS.items():
        for ip, count in ip_cases():
            yield name, dict(ip=ip, count=count, stream_port=spec["listener_port"])
        # The key port is the stream's +0x90 word, whatever its value.
        yield name, dict(ip=ipaddress.IPv4Address("192.0.2.10"), count=0, stream_port=0x1234)


VECTOR_HEADER = ("builder\tlistener_port\tfamily\taddress\tcount_in\toutcome\tcount_out\t"
                 "key_variant\tkey_addr\tkey_port\tkey_tail_untouched\tarc_counts\tevents\tfuture_flag")


def vector_rows(img, patches=None, only=None):
    rows = []
    for name, case in cases():
        if only and name != only:
            continue
        r = Run(img, BUILDERS[name], case, patches).go()
        rows.append("\t".join(str(v) for v in (
            name, case["stream_port"], "v%d" % case["ip"].version, address_text(case["ip"]), case["count"],
            r["outcome"], r["count_out"], r["variant"], r["key_addr"], r["key_port"],
            int(r["untouched"]), "/".join(map(str, r["arcs"])), r["events"] or "-",
            r.get("future_flag", "-"))))
    return rows


# ---------------------------------------------------------------- teardown (release)
# The poll-driven teardown block of each connection future, run from its registry load to the
# instruction after the unlock. rbx is the future. The map keeps two forms: a tree when its
# first word is i64::MIN (lookup 0x1d662d0, count at node+8+8*index) and a ring of 32-byte
# entries otherwise (lookup 0x24c9eb0, count at buffer+32*((index+head) mod cap)+0x18).
TREE_LOOKUP, RING_LOOKUP = 0x1D662D0, 0x24C9EB0
TEARDOWNS = {
    "network": dict(fde=(0x2AF8BE0, 0x2AF9C09), start=0x2AF96D8, stop=0x2AF97D6, registry=0x138, port=0x390),
    "external_tx": dict(fde=(0x2AF9C10, 0x2AFA13F), start=0x2AF9E6E, stop=0x2AF9F48, registry=0x128, port=0x380),
}
FUTURE = x.HEAP_BASE + 0x8000
RING = x.HEAP_BASE + 0x9000
NODE = x.HEAP_BASE + 0xA000
UNTOUCHED = 0x5EED5EED5EED5EED


class Teardown:
    def __init__(self, img, name, case):
        self.spec, self.case, self.key, self.lookups = TEARDOWNS[name], case, None, []
        m = x.Machine(img)
        for slot in (LOCK_SLOW, UNLOCK_SLOW):
            m.memory.statics[slot] = SLOW_MARK
        m.slots[SLOW_MARK] = self.on_slow
        m.calls[TREE_LOOKUP] = self.on_tree
        m.calls[RING_LOOKUP] = self.on_ring
        m.memory.reset()
        self.m = m

    def on_slow(self, cpu):
        raise x.Panicked("lock slow path")

    def locked(self):
        require(self.m.memory.read(REGISTRY + 0x10, 1) == 1, "lookup runs under the registry lock")

    def on_tree(self, cpu):
        r, mem, case = cpu.regs, cpu.memory, self.case
        self.locked()
        require(r[x.RSI] == NODE - 0x100 and r[x.RDX] == 2, "tree root and height from the map")
        self.key = mem.bytes_at(r[x.RCX], 0x14)
        mem.write(r[x.RDI], 1, 0 if case["lookup"] == "found" else 1)
        mem.write(r[x.RDI] + 8, 8, NODE)
        mem.write(r[x.RDI] + 0x18, 8, case["index"])
        self.lookups.append("tree")

    def on_ring(self, cpu):
        r, mem, case = cpu.regs, cpu.memory, self.case
        self.locked()
        require(r[x.RDI] == REGISTRY + 0x18, "ring map pointer")
        self.key = mem.bytes_at(r[x.RSI], 0x14)
        cpu.regs[x.RAX] = 0 if case["lookup"] in ("found", "index_past_len") else 1
        cpu.regs[x.RDX] = case["index"]
        cpu.keep_rdx = True
        self.lookups.append("ring")

    def go(self):
        spec, case, mem = self.spec, self.case, self.m.memory
        future = bytearray(bytes((0x30 + i) & 0xFF for i in range(0x400)))
        struct.pack_into("<Q", future, spec["registry"], REGISTRY)
        ip = case["ip"]
        struct.pack_into("<H", future, spec["port"], case["port"])
        future[spec["port"] + 3] = 0 if ip.version == 4 else 1
        future[spec["port"] + 4:spec["port"] + 4 + len(ip.packed)] = ip.packed
        mem.put_bytes(FUTURE, bytes(future))
        mem.put_bytes(REGISTRY, struct.pack("<QQ", STRONG, 1) + b"\x00" * 8)
        if case["form"] == "tree":
            root = 0 if case["lookup"] == "empty" else NODE - 0x100
            mem.put_bytes(REGISTRY + 0x18, struct.pack("<qQQQ", -(1 << 63), root, 2, 0))
            cell = NODE + 8 + 8 * case["index"]
        else:
            cap, head, length = 16, case["head"], 4
            mem.put_bytes(REGISTRY + 0x18, struct.pack("<QQQQ", cap, RING, head, length))
            cell = RING + 32 * ((case["index"] + head) % cap) + 0x18
        for slot in range(16):  # every ring count and tree value starts untouched
            mem.write(RING + 32 * slot + 0x18, 8, UNTOUCHED)
            mem.write(NODE + 8 + 8 * slot, 8, UNTOUCHED)
        if case["lookup"] in ("found",):
            mem.write(cell, 8, case["count"])
        m = self.m
        m.regs = [x.POISON] * 16
        m.regs[x.RBX] = FUTURE
        m.regs[x.RSP] = x.STACK_TOP - 0x1000
        lo, hi = spec["fde"]
        pc, steps = spec["start"], 0
        with LocalForms():
            while pc != spec["stop"]:
                steps += 1
                require(steps < 5000 and lo <= pc < hi, "teardown left its block at %#x" % pc)
                row = m.cache.get(pc)
                if row is None:
                    row = x.decode(m.read_code, pc)
                    m.cache[pc] = row
                pc = m.step(row)
        require(mem.read(REGISTRY + 0x10, 1) == 0, "registry unlocked after the teardown")
        changed = [slot for slot in range(16) if (RING + 32 * slot + 0x18 != cell and mem.read(RING + 32 * slot + 0x18, 8) != UNTOUCHED)
                   or (NODE + 8 + 8 * slot != cell and mem.read(NODE + 8 + 8 * slot, 8) != UNTOUCHED)]
        require(not changed, "teardown wrote another count")
        after = mem.read(cell, 8)
        out = dict(count_out="untouched" if after == UNTOUCHED else after, lookups=",".join(self.lookups) or "-")
        if self.key is not None:
            width = 4 if self.key[0] == 0 else 16
            out.update(variant=self.key[0], key_addr=self.key[1:1 + width].hex(),
                       key_port=struct.unpack_from("<H", self.key, 0x12)[0])
        return out


def teardown_cases():
    v4, v6 = ipaddress.IPv4Address("192.0.2.10"), ipaddress.IPv6Address("2001:db8::1")
    for name, port in (("network", 4003), ("external_tx", 3998)):
        for form in ("ring", "tree"):
            for count in (0, 1, 2, 3, U64):
                yield name, dict(form=form, lookup="found", count=count, index=2, head=3, ip=v4, port=port)
            yield name, dict(form=form, lookup="missing", count=None, index=0, head=3, ip=v4, port=port)
        yield name, dict(form="ring", lookup="found", count=2, index=3, head=14, ip=v4, port=port)  # wraps
        yield name, dict(form="ring", lookup="index_past_len", count=None, index=4, head=3, ip=v4, port=port)
        yield name, dict(form="tree", lookup="empty", count=None, index=0, head=0, ip=v4, port=port)
        yield name, dict(form="ring", lookup="found", count=2, index=1, head=0, ip=v6, port=port)


TEARDOWN_HEADER = ("teardown\tlistener_port\tfamily\taddress\tform\tlookup\thead\tindex\tcount_in\tcount_out\t"
                   "lookups\tkey_variant\tkey_addr\tkey_port")


def teardown_rows(img):
    rows = []
    for name, case in teardown_cases():
        r = Teardown(img, name, case).go()
        rows.append("\t".join(str(v) for v in (
            name, case["port"], "v%d" % case["ip"].version, address_text(case["ip"]), case["form"], case["lookup"],
            case["head"], case["index"], "-" if case["count"] is None else case["count"], r["count_out"],
            r["lookups"], r.get("variant", "-"), r.get("key_addr", "-"), r.get("key_port", "-"))))
    return rows


# ---------------------------------------------------------------- static facts
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def sweep(img, start, end):
    """Linear sweep from an FDE start; every fact must sit on an instruction start."""
    out = {}
    blob = img.blob[img.offset(start):img.offset(start) + (end - start)]
    for insn in CS.disasm(blob, start):
        out[insn.address] = insn
    return out


def text(insn):
    s = ("%s %s" % (insn.mnemonic, insn.op_str)).strip()
    for op in insn.operands:
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            s += " => %#x" % (insn.address + insn.size + op.mem.disp)
    return s


def cstring(img, va, n):
    return bytes(img.blob[img.offset(va):img.offset(va) + n]).decode()


FACTS = {
    # External tx builder 0x29f7780 (FDE ..0x29f7c0e).
    0x29F7791: ("x.input", "mov r14, rdi"),
    0x29F7812: ("x.registry", "mov rbx, qword ptr [r14 + 0x118]"),
    0x29F7836: ("x.tag", "movzx ebp, word ptr [r14 + 0x98]"),
    0x29F783E: ("x.v4", "mov edx, dword ptr [r14 + 0x9a]"),
    0x29F787B: ("x.family", "test bpl, 1"),
    0x29F78A4: ("x.v6_head", "shld r13d, edx, 0x10"),
    0x29F78B1: ("x.v4_addr", "mov r13d, edx"),
    0x29F78B4: ("x.flag", "movzx eax, byte ptr [r14 + 0x130]"),
    0x29F78C0: ("x.port", "movzx r12d, word ptr [rsp + 0x168]"),
    0x29F78D1: ("x.lock", "lock cmpxchg byte ptr [rbx + 0x10], cl"),
    0x29F78F2: ("x.key_variant", "mov byte ptr [rsp + 0x4c], r15b"),
    0x29F78F7: ("x.key_addr", "mov dword ptr [rsp + 0x4d], r13d"),
    0x29F78FC: ("x.key_port", "mov word ptr [rsp + 0x5e], r12w"),
    0x29F7912: ("x.entry", "call 0x2db50f0"),
    0x29F791F: ("x.insert", "call 0x2423f70"),
    0x29F7924: ("x.exempt", "cmp r13d, 0x100007f"),
    0x29F792E: ("x.exempt_family", "or dl, bpl"),
    0x29F7934: ("x.cap", "cmp rcx, 2"),
    0x29F7943: ("x.branch", "jne 0x29f79a9"),
    0x29F79A9: ("x.inc", "inc rcx"),
    0x29F79B3: ("x.saturate", "cmovne rdx, rcx"),
    0x29F79B7: ("x.store", "mov qword ptr [rax], rdx"),
    0x29F79BE: ("x.unlock", "lock cmpxchg byte ptr [r14], cl"),
    0x29F7B0D: ("x.location", "lea rsi, [rip + 0x3a4c4dc] => 0x6443ff0"),
    0x29F7B17: ("x.spawn", "call 0x2b13c40"),
    # Network builder 0x29f7280 (FDE ..0x29f7780), the step it mirrors.
    0x29F7346: ("n.tag", "movzx ebp, word ptr [r14 + 0xd8]"),
    0x29F73D0: ("n.port", "movzx r12d, word ptr [rsp + 0x168]"),
    0x29F7434: ("n.exempt", "cmp r13d, 0x100007f"),
    0x29F743E: ("n.exempt_family", "or dl, bpl"),
    0x29F7444: ("n.cap", "cmp rcx, 2"),
    0x29F74FD: ("n.saturate", "cmovne rdx, rcx"),
    0x29F7671: ("n.spawn", "call 0x2b13a30"),
    # Server poll 0x2afa140: arm 0 (external tx) and arm 1 (network).
    0x2AFA3C8: ("s.dispatch", "jmp rcx"),
    0x2AFA4AC: ("s.registry", "mov r14, qword ptr [rbx + 0x108]"),
    0x2AFA54D: ("s.registry_input", "mov qword ptr [rsp + 0x1c0], r14"),
    0x2AFA575: ("s.tag_input", "mov word ptr [rsp + 0x140], ax"),
    0x2AFA581: ("s.addr_input", "mov dword ptr [rsp + 0x142], eax"),
    0x2AFA5A2: ("s.flag0", "mov byte ptr [rsp + 0x1d8], 0"),
    0x2AFA5B2: ("s.arm0_builder", "call 0x29f7780"),
    0x2AFA64D: ("s.arm1_family", "test r13b, 1"),
    0x2AFA760: ("s.arm1_exempt", "cmp r15d, 0x100007f"),
    0x2AFA76D: ("s.arm1_label", "lea rcx, [rip - 0x21bf1b3] => 0x93b5c1"),
    0x2AFA7D1: ("s.arm1_gate", "call 0x4f0e050"),
    0x2AFA7D8: ("s.arm1_close", "je 0x2afa657"),
    0x2AFAA6E: ("s.flag1", "mov byte ptr [rsp + 0x1e8], 1"),
    0x2AFAA79: ("s.arm1_builder", "call 0x29f7280"),
    0x2AFAC9D: ("s.callsite", "call qword ptr [rip + 0x39e4d4d] => 0x64df9f0"),
    0x2AFACA3: ("s.callsite_back", "jmp 0x2afa3f3"),
    # Acceptor 0x2cc02d0: IPv6 peers become an error, every result is tagged IPv4.
    0x2CC0A9A: ("a.family", "test r15b, 1"),
    0x2CC0A9E: ("a.v4_path", "je 0x2cc0c6d"),
    0x2CC0AA4: ("a.message", "lea rdi, [rip - 0x26b120d] => 0x60f89e"),
    0x2CC0AAB: ("a.message_len", "mov esi, 9"),
    0x2CC0BFF: ("a.tag", "mov word ptr [rbx + 0xc8], 0"),
    0x2CC0C34: ("a.err", "cmp r12, 2"),
    0x2CC0C38: ("a.err_delay", "je 0x2cc057a"),
    0x2CC058B: ("a.delay", "mov qword ptr [rbx + 0xf8], rax"),
    # External tx connection poll 0x2af9c10 (FDE ..0x2afa13f): state byte, teardown.
    0x2AF9C24: ("t.state", "movzx eax, byte ptr [rdi + 0x394]"),
    0x2AF9E6E: ("t.registry", "mov r15, qword ptr [rbx + 0x128]"),
    0x2AF9E7D: ("t.lock", "lock cmpxchg byte ptr [r15 + 0x10], cl"),
    0x2AF9E89: ("t.key_last", "movzx eax, byte ptr [rbx + 0x393]"),
    0x2AF9E94: ("t.key_head", "movups xmm0, xmmword ptr [rbx + 0x383]"),
    0x2AF9EA0: ("t.key_port", "movzx eax, word ptr [rbx + 0x380]"),
    0x2AF9EBA: ("t.form", "cmp r13, rax"),
    0x2AF9ED4: ("t.tree_lookup", "call 0x1d662d0"),
    0x2AF9EFC: ("t.ring_lookup", "call 0x24c9eb0"),
    0x2AF9F2D: ("t.floor", "cmp rcx, 1"),
    0x2AF9F31: ("t.decrement", "adc rcx, -1"),
    0x2AF9F35: ("t.store", "mov qword ptr [rax], rcx"),
    0x2AF9F3C: ("t.unlock", "lock cmpxchg byte ptr [r12], cl"),
    # Network connection poll 0x2af8be0 (FDE ..0x2af9c09): the teardown it mirrors.
    0x2AF96D8: ("tn.registry", "mov r15, qword ptr [rbx + 0x138]"),
    0x2AF9701: ("tn.key_head", "movdqu xmm0, xmmword ptr [rbx + 0x393]"),
    0x2AF9712: ("tn.key_port", "movzx eax, word ptr [rbx + 0x390]"),
    0x2AF97BB: ("tn.floor", "cmp rcx, 1"),
    0x2AF97BF: ("tn.decrement", "adc rcx, -1"),
    # Spawn chain of the external tx future.
    0x2B13DB2: ("c.bind_a", "call 0x2b3f4e0"),
    0x2B13DC4: ("c.bind_b", "call 0x2b3fd40"),
    0x2B3F508: ("c.cell_a", "call 0x2cd0cf0"),
    0x2B3FD6F: ("c.cell_b", "call 0x2cd2020"),
    0x2CD0D64: ("c.vtable_a", "lea rax, [rip + 0x3779655] => 0x644a3c0"),
    0x2CD2094: ("c.vtable_b", "lea rax, [rip + 0x3777bf5] => 0x6449c90"),
    0x2B27589: ("c.harness_a", "call 0x2af9c10"),
    0x2B28019: ("c.harness_b", "call 0x2af9c10"),
}

FACT_RANGES = ((0x29F7780, 0x29F7C0E), (0x29F7280, 0x29F7780), (SERVER, SERVER_END), (ACCEPT, ACCEPT_END),
               (0x2AF9C10, 0x2AFA13F), (0x2AF8BE0, 0x2AF9C09), (0x2B13C40, 0x2B13E43), (0x2B3F4E0, 0x2B3F5C3),
               (0x2B3FD40, 0x2B3FE4D), (0x2CD0CF0, 0x2CD0E7B), (0x2CD2020, 0x2CD21AB), (0x2B273F0, 0x2B2795B),
               (0x2B27E80, 0x2B283BF))


def static_rows(img):
    rows = []
    decoded = {}
    for start, end in FACT_RANGES:
        require(img.exact_fde(start) == (start, end), "FDE extent %#x..%#x" % (start, end))
        decoded.update(sweep(img, start, end))
    for va, (role, want) in sorted(FACTS.items()):
        require(va in decoded, "%s %#x is not an instruction start" % (role, va))
        got = text(decoded[va])
        require(got == want, "%s %#x: %r != %r" % (role, va, got, want))
        rows.append("fact\t%s\t%#x\t%s" % (role, va, got))

    # Literals.
    for va, n, want in ((0x93B5C1, 17, "server_is_node_ip"), (0x60F89E, 9, "ip not v4"),
                        (0x6061AE, 11, "external_tx"), (0x6061EC, 21, "consensus external tx"),
                        (0x606201, 17, "consensus network")):
        require(cstring(img, va, n) == want, "literal %#x" % va)
        rows.append("literal\t%s\t%#x\t%d" % (want, va, n))
    require(struct.unpack_from("<d", img.blob, img.offset(0x2CC0581) + 2)[0] == 1.0, "1.0 s error delay")
    rows.append("literal\terror_delay_f64\t%#x\t1.0" % 0x2CC0581)

    # select! dispatch table 0x604384: index -> arm.
    base = DISPATCH_TABLE
    arms = [base + struct.unpack_from("<i", img.blob, img.offset(base) + 4 * i)[0] for i in range(4)]
    require(arms[:3] == [0x2AFA3CA, 0x2AFA632, 0x2AFA5BC], "dispatch table arms")
    rows.append("table\tdispatch\t%#x\t%s" % (base, ",".join("%#x" % a for a in arms)))

    # Arm 0 control-flow census: from the dispatch target to the builder call, the only
    # control transfers are the memcpy calls, the callsite-registration detour that jumps back,
    # and the refcount-overflow traps to 0x2afa303 (ud2).
    server = sweep(img, SERVER, SERVER_END)
    require(server[0x2AFA303].mnemonic == "ud2", "0x2afa303 is ud2")
    transfers = []
    for va in sorted(server):
        if 0x2AFA3CA <= va < 0x2AFA5B7 or 0x2AFAC5C <= va < 0x2AFACA8:
            insn = server[va]
            if insn.group(capstone.CS_GRP_JUMP) or insn.group(capstone.CS_GRP_CALL) or insn.mnemonic == "ret":
                transfers.append("%#x:%s" % (va, text(insn)))
    want = ["0x2afa3df:call qword ptr [rip + 0x39e5123] => 0x64df508",
            "0x2afa3ed:jne 0x2afac5c",
            "0x2afa3fe:jle 0x2afa303", "0x2afa40f:jle 0x2afa303", "0x2afa426:jle 0x2afa303",
            "0x2afa440:jle 0x2afa303", "0x2afa456:jle 0x2afa303", "0x2afa48f:jle 0x2afa303",
            "0x2afa4b7:jle 0x2afa303",
            "0x2afa4d2:call qword ptr [rip + 0x39e5030] => 0x64df508",
            "0x2afa5b2:call 0x29f7780",
            "0x2afac9d:call qword ptr [rip + 0x39e4d4d] => 0x64df9f0",
            "0x2afaca3:jmp 0x2afa3f3"]
    require(transfers == want, "arm 0 transfers: %r" % transfers)
    rows.append("census\tarm0_transfers\t0x2afa3ca..0x2afa5b7+0x2afac5c..0x2afaca8\t%s" % " | ".join(transfers))
    # No reference to the node-IP check or to the stream destructor in arm 0.
    for va in sorted(server):
        if 0x2AFA3CA <= va < 0x2AFA5B7:
            require("0x4f0e050" not in text(server[va]) and "0x2ab9750" not in text(server[va]),
                    "arm 0 references the gate or the stream destructor")
    # The callsite detour is entered only from 0x2afa3ed.
    entries = [va for va, insn in server.items() if insn.group(capstone.CS_GRP_JUMP)
               and insn.op_str == "0x2afac5c"]
    require(entries == [0x2AFA3ED], "callsite detour entries")
    # Every reference to the two builders in the whole server FDE.
    refs = {t: [va for va, insn in server.items() if insn.op_str == "%#x" % t] for t in (0x29F7780, 0x29F7280, NODE_IP_CHECK)}
    require(refs == {0x29F7780: [0x2AFA5B2], 0x29F7280: [0x2AFAA79], NODE_IP_CHECK: [0x2AFA7D1]}, "server references %r" % refs)
    rows.append("census\tserver_refs\t%#x..%#x\t%s" % (SERVER, SERVER_END, " ".join(
        "%#x@%s" % (t, ",".join("%#x" % v for v in vs)) for t, vs in refs.items())))

    # Acceptor: the result's SocketAddr tag word at rbx+0xc8 has exactly one store, the
    # constant 0 (IPv4); its V6 branch builds the "ip not v4" error instead.
    acceptor = sweep(img, ACCEPT, ACCEPT_END)
    stores = []
    for va, insn in sorted(acceptor.items()):
        for op in insn.operands:
            if (op.type == capstone.x86.X86_OP_MEM and op.access & capstone.CS_AC_WRITE
                    and op.mem.base == capstone.x86.X86_REG_RBX and op.mem.index == 0
                    and op.mem.disp <= 0xC8 < op.mem.disp + op.size):
                stores.append(va)
    require(stores == [0x2CC0BFF], "acceptor tag stores %r" % stores)
    rows.append("census\tacceptor_tag_stores\trbx+0xc8\t%s" % ",".join("%#x" % v for v in stores))
    # Spawn chain: RELATIVE slot 0 of each task vtable names its harness, and every link has a
    # single rel32 call or RIP-relative lea reference in .text (E8/E9 and 48/4c 8d forms).
    relative = img.relative()
    for vtable, harness in ((0x644A3C0, 0x2B273F0), (0x6449C90, 0x2B27E80)):
        require(relative.get(vtable) == harness, "vtable %#x slot 0" % vtable)
        named = sorted(slot for slot, target in relative.items() if target == harness)
        require(named == [vtable], "RELATIVE slots naming %#x: %r" % (harness, named))
        trailer = struct.unpack_from("<3Q", img.blob, img.offset(vtable) + 0x38)
        require(trailer == (0x3D0, 0x20, 0x28), "vtable %#x trailer %r" % (vtable, trailer))
        rows.append("vtable\t%#x\tslot0=%#x\ttrailer=%s" % (vtable, harness, ",".join("%#x" % v for v in trailer)))
    text_va, code = img.text_bytes()
    want_refs = {0x2B13C40: ["0x29f7b17"], 0x2B3F4E0: ["0x2b13db2"], 0x2B3FD40: ["0x2b13dc4"],
                 0x2CD0CF0: ["0x2b3f508"], 0x2CD2020: ["0x2b3fd6f"], 0x2AF9C10: ["0x2b27589", "0x2b28019"],
                 0x644A3C0: ["0x2cd0d64"], 0x6449C90: ["0x2cd2094"]}
    found = {target: [] for target in want_refs}
    wanted = np.array(sorted(want_refs), dtype=np.int64)
    raw = np.frombuffer(code, dtype=np.uint8)
    for disp_at, size, first in ((1, 5, (0xE8, 0xE9)), (3, 7, (0x48, 0x4C))):
        for phase in range(4):
            count = (len(code) - phase - disp_at - 4) // 4 + 1
            rel = np.frombuffer(code, dtype="<i4", count=count, offset=phase + disp_at).astype(np.int64)
            at = phase + 4 * np.arange(count, dtype=np.int64)
            hits = at[np.isin(text_va + at + size + rel, wanted)]
            for p in hits.tolist():
                if raw[p] not in first or (size == 7 and (raw[p + 1] != 0x8D or raw[p + 2] & 0xC7 != 0x05)):
                    continue
                target = text_va + p + size + struct.unpack_from("<i", code, p + disp_at)[0]
                found[target].append("%#x" % (text_va + p))
    for target in found:
        found[target].sort(key=lambda v: int(v, 16))
    require(found == want_refs, "spawn chain references %r" % found)
    rows.append("census\tspawn_chain_refs\t.text\t%s" % " ".join(
        "%#x@%s" % (t, ",".join(v)) for t, v in sorted(found.items())))
    # The external tx future's drop glue 0x2aac510 never looks the count up or decrements it.
    glue_start, glue_end = img.exact_fde(0x2AAC510)
    glue = sweep(img, glue_start, glue_end)
    bad = [va for va, insn in glue.items() if insn.mnemonic in ("adc", "lock cmpxchg")
           or insn.op_str in ("%#x" % TREE_LOOKUP, "%#x" % RING_LOOKUP)]
    require(not bad, "drop glue touches the count: %r" % bad)
    rows.append("census\tdrop_glue_no_count\t%#x..%#x\t%d instructions" % (glue_start, glue_end, len(glue)))
    # The select poll calls the same acceptor for all three arms.
    sel_start, sel_end = img.fde(SELECT)
    require(sel_start == SELECT, "select FDE start")
    select = sweep(img, sel_start, sel_end)
    accept_calls = [va for va, insn in sorted(select.items()) if insn.mnemonic == "call" and insn.op_str == "0x2cc02d0"]
    require(len(accept_calls) == 9, "select acceptor calls %r" % accept_calls)
    rows.append("census\tselect_acceptor_calls\t%#x..%#x\t%s" % (sel_start, sel_end, ",".join("%#x" % v for v in accept_calls)))
    return rows


# ---------------------------------------------------------------- controls
# Each byte patch must change at least one vector of the builder it patches.
CONTROLS = [
    ("x.cap_3", "external_tx", {0x29F7937: 0x03}),
    ("x.exempt_127.0.0.2", "external_tx", {0x29F792A: 0x02}),
    ("x.exempt_ignores_family", "external_tx", {0x29F7930: 0xD2}),  # or dl, bpl -> or dl, dl
    ("x.cmove", "external_tx", {0x29F79B5: 0x44}),  # cmovne -> cmove
    ("x.port_from_stream+0x92", "external_tx", {0x29F78C5: 0x6A}),  # [rsp+0x168] -> [rsp+0x16a]
    ("x.inc_to_dec", "external_tx", {0x29F79AB: 0xC9}),  # inc rcx -> dec rcx
    ("n.cap_3", "network", {0x29F7447: 0x03}),
    ("n.exempt_127.0.0.2", "network", {0x29F743A: 0x02}),
    ("n.exempt_ignores_family", "network", {0x29F7440: 0xD2}),
    ("n.cmove", "network", {0x29F74FF: 0x44}),
]


def control_rows(img, baseline):
    rows = []
    by_builder = {}
    for row in baseline:
        by_builder.setdefault(row.split("\t", 1)[0], []).append(row)
    for name, builder, patch in CONTROLS:
        for va, byte in patch.items():
            original = img.blob[img.offset(va)]
            require(original != byte, "control %s does not change %#x" % (name, va))
        try:
            got = vector_rows(img, patch, only=builder)
            changed = sum(1 for a, b in zip(got, by_builder[builder]) if a != b)
            result = "changed %d/%d vectors" % (changed, len(got))
            require(changed > 0, "control %s left every vector unchanged" % name)
        except (x.Halt, x.Panicked, Mismatch) as error:
            result = "rejected: %s" % str(error).split("\n")[0][:80]
        rows.append("%s\t%s\t%s\t%s" % (name, builder, ",".join("%#x=%02x" % kv for kv in patch.items()), result))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(hashlib.sha256(blob).hexdigest() == SHA256, "target digest")
    img = x.Image(blob)
    for name, spec in BUILDERS.items():
        require(img.exact_fde(spec["entry"]) == (spec["entry"], spec["end"]), "%s FDE" % name)
    vectors = [VECTOR_HEADER] + vector_rows(img)
    facts = static_rows(img)
    facts += ["local_decode\tbyte_cmpxchg\t%#x\t%s" % (va, raw) for va, raw in sorted(LOCAL_SITES.items())]
    controls = control_rows(img, vectors[1:])
    teardown = [TEARDOWN_HEADER] + teardown_rows(img)
    outputs = {"vectors.tsv": vectors, "teardown.tsv": teardown, "facts.tsv": facts, "controls.tsv": controls}
    status = 0
    for name, rows in outputs.items():
        data = "\n".join(rows) + "\n"
        path = HERE / name
        if args.write:
            path.write_text(data)
        elif not path.exists() or path.read_text() != data:
            print("DIFF %s" % name)
            status = 1
    print("vectors %d, teardown %d, facts %d, controls %d, local byte-cmpxchg sites %d" % (
        len(vectors) - 1, len(teardown) - 1, len(facts), len(controls), len(LOCAL_SITES)))
    print("FAIL" if status else ("WROTE" if args.write else "PASS"))
    return status


if __name__ == "__main__":
    sys.exit(main())
