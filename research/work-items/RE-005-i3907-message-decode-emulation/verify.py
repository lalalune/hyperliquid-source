#!/usr/bin/env python3
"""RE-005 #3907: the #115 decoder of the seven-way consensus message, 0x2b6aea0..0x2b6bae9, run end to end, and its
values encoded again by #115 0x5823750.

The message is an address, a variant number and one of: an opaque buffer behind a shared pointer; a timeout
certificate; a signed header; a signed vote; a signed timeout vote with its certificate; a signed heartbeat with an
optional snapshot; a signed pair of addresses with two numbers. The target's name for the type is "Msg". Everything
below the entry is target code, including the maps, the sets and the drop glue that runs when a later field fails.

The harness and the driver (inputs in parallel, inverted branches, coverage) of
RE-005-i3907-gossip-response-decode-emulation are imported after checking their digest. The ELF is read as data after
its SHA-256 check (tools/x86_115.py) and never executed.

    python3 research/work-items/RE-005-i3907-message-decode-emulation/verify.py          # check
    python3 research/work-items/RE-005-i3907-message-decode-emulation/verify.py --write  # regenerate
"""
from __future__ import annotations

import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

GR_PATH = ROOT / "research/work-items/RE-005-i3907-gossip-response-decode-emulation/verify.py"
GR_SHA256 = "5968f26b9da8a5d7b5868c09df2ef01417e88ec716f48f7611f7a138e0bfb957"
if hashlib.sha256(GR_PATH.read_bytes()).hexdigest() != GR_SHA256:
    raise SystemExit("gossip-response harness digest changed: %s" % GR_PATH)
_spec = importlib.util.spec_from_file_location("gossip_response_harness", GR_PATH)
GR = sys.modules["gossip_response_harness"] = importlib.util.module_from_spec(_spec)  # worker processes look it up by name
_spec.loader.exec_module(GR)
BS, BH, KM = GR.BS, GR.BH, GR.KM

ENTRY, ENCODER = 0x2B6AEA0, 0x5823750
SCOPE = {
    0x2B6AEA0: "message", 0x2706B60: "signed heartbeat", 0x2706FA0: "signed pair", 0x2E41AE0: "timeout vote body",
    0x2E41660: "vote body", 0x2E3C6C0: "timeout certificate", 0x2E3C2E0: "QC", 0x232B210: "Option<HeartbeatSnapshot>",
    0x2702800: "HeartbeatSnapshot", 0x2CF04A0: "options of the snapshot", 0x2707930: "ValidatorStakes",
    0x5823750: "message, sized encoder",
}
RELATIVE = {0x64E8658: 0x4F44890, 0x64EB588: 0x4E8B1E0, 0x64E5468: 0x4F39AF0}
DISCOVERED = (
    0x581EC90, 0x581F160, 0x5966CD0, 0x5966B90, 0x59677C0, 0x59676C0, 0x5B56070, 0x5B561E0, 0x4E05AD0,
    0x58290F0, 0x5B5B360, 0x232B4E0, 0x26DE060, 0x1C83B40, 0x232CB60, 0x2DB0090, 0x5B5C1C0, 0x4E059D0,
    0x5826B20, 0x542D860, 0x5826C70, 0x59CDF40, 0x4E057E0, 0x5826DC0, 0x542D2C0, 0x5827E70, 0x2E064E0,
    0x2447F90, 0x2784440, 0x4F44890, 0x4F82DB0, 0x4E8B1E0, 0x23A87B0, 0x4F39AF0, 0x4FAA980, 0x5200190,
    0x51FF790, 0x2474D20,
)
NICHE = 1 << 63
ERR = NICHE + 7
RES, OUT, RES_SIZE = X.HEAP_BASE + 0x400, X.HEAP_BASE + 0x700, 0x190
HEADER = GR.HEADER


class Harness(GR.Harness):
    def __init__(self, img, patches=None, refuse=None):
        super().__init__(img, patches, refuse)
        self.m.real |= frozenset((*SCOPE, *DISCOVERED))
        for slot, target in RELATIVE.items():
            self.m.memory.statics[slot] = target

    def decode(self, raw, limit):
        mem = self.m.memory
        mem.reset(0x20000)
        self.events, self.sizes, self.count, self.bump = [], {}, 0, KM.ARENA
        self.leaf, self.refused, self.rows = None, False, None
        mem.put_bytes(RES, b"\x5a" * RES_SIZE)
        if raw:
            mem.put_bytes(KM.INPUT, raw)
        mem.put_bytes(KM.DEC, struct.pack("<QQQQQ", 0 if limit is None else 1, limit or 0, KM.INPUT, len(raw), 0))
        try:
            self.go("decode", ENTRY, {X.RDI: RES, X.RSI: KM.DEC})
            if mem.read(RES, 8) == ERR:
                state, output = "err", self.error(RES + 8)
                if self.sizes:
                    raise X.Halt("live allocations after an error: %s" % self.sizes)
            else:
                state, output = "ok", "value"
        except KM.NoReturn as stop:
            state, output = "noreturn", str(stop)
        _, _, ptr, left, read = struct.unpack("<QQQQQ", mem.bytes_at(KM.DEC, 40))
        if ptr != KM.INPUT + len(raw) - left:
            raise X.Halt("cursor pointer and length disagree")
        return state, output, len(raw) - left, read, ";".join(self.events) or "-"

    def encode(self):
        mem, before = self.m.memory, dict(self.sizes)
        held = {at: mem.bytes_at(at, n) for at, n in before.items() if n}
        value = mem.bytes_at(RES, RES_SIZE)
        self.events, self.refuse = [], None
        if self.go("encode", ENCODER, {X.RDI: OUT, X.RSI: RES, X.RDX: 0, X.RCX: 0}) != OUT:
            raise X.Halt("result pointer")
        tag, cap, ptr, n = struct.unpack("<4Q", mem.bytes_at(OUT, 32))
        if tag != 8 or n != cap or self.events != ["malloc(%d)" % cap] or self.sizes.pop(ptr) != cap:
            raise X.Halt("encoder result")
        if self.sizes != before or mem.bytes_at(RES, RES_SIZE) != value or any(mem.bytes_at(at, len(b)) != b for at, b in held.items()):
            raise X.Halt("the encoder changed the value")
        return mem.bytes_at(ptr, n)


# inputs ------------------------------------------------------------------------------------------------
varint = KM.varint
WIDTHS = GR.WIDTHS
SENDER = b"\x31" * 20


def key(k):
    if not 0 <= k <= 0xFFFF:
        raise ValueError('kid out of u16 range: %r' % (k,))
    return bytes([0x42] * 18 + [k >> 8, k & 0xFF])


def signed(n):
    return BS.signature(n & 1)


def rows(kids):
    return varint(len(kids)) + b"".join(key(k) + varint(1000 * i) for i, k in enumerate(kids))


def keys(kids):
    return varint(len(kids)) + b"".join(key(k) for k in kids)


def snapshot(stakes, extra, values):
    out = b"\x00" if stakes is None else b"\x01" + rows(stakes[0]) + keys(stakes[1])
    return b"\x01" + out + (b"\x00" if extra is None else b"\x01" + keys(extra)) + rows(values)


def heartbeat(words=(1, 2, 3, 4), snap=b"\x00", k=0):
    a, b, c, d = words
    return signed(k) + key(5) + varint(a) + varint(b & 0xFFFFFFFF) + varint(c) + varint(d) + snap


def vote(words, k=0):
    return signed(k) + key(6) + b"".join(varint(w) for w in words) + b"\xC5" * 32


def timeout_vote(b, words, kids, k=1):
    return signed(k) + key(7) + b"".join(varint(w) for w in words) + b.qc(kids)


def pair(x, y, k=0):
    return signed(k) + key(8) + key(9) + varint(x) + varint(y)


def msg(tag, body):
    return SENDER + varint(tag) + body


def samples(b):
    """One small input per variant; each is cut at every byte, run under every limit and with every allocation refused."""
    return {"opaque": msg(0, varint(5) + b"abcde"), "timeout": msg(1, b.tc(7, [3, 1, 3], [5, 4], None)[1:-1]),
            "header": msg(2, signed(1) + BH.full(b)), "vote": msg(3, vote((1, 251, 65536, 1 << 40, 0))),
            "timeout_vote": msg(4, timeout_vote(b, (1, 251, 65536), [2, 1, 2])),
            "heartbeat": msg(5, heartbeat((251, 65536, 7, 1 << 40), snapshot(([3, 1, 3], [2, 1, 2]), [5, 4], [9, 8]))),
            "pair": msg(6, pair(65536, 251))}


def cases():
    out = []
    b = BH.Build()

    def add(kind, raw, limit=None, refuse=None):
        out.append((kind, raw, limit, refuse))
    # 1. Variant numbers and markers.
    for tag in [bytes([n]) for n in (*range(9), 249, 250, 254, 255)] + [b"\xfb\x07\x00", b"\xfb\x00\x00", b"\xfc" + bytes(4), b"\xfc\x00\x00\x00\x80",
                                                                        b"\xfd" + bytes(8)]:
        add("variant", SENDER + tag)
        add("variant", SENDER + tag + bytes(300))
    for name, raw in samples(b).items():
        add("full", raw + b"tail")
        for at in range(20, len(raw)):  # every byte replaced by one that is wrong as a marker, a presence octet or a length
            add("marker", raw[:at] + b"\xfe" + raw[at + 1:])
    # 2. Opaque buffers.
    for n in (0, 1, 250, 251, 65535, 65536):
        add("opaque", msg(0, varint(n) + BS.payload(1, n)))
    for n in (6, 1 << 40, 1 << 63, (1 << 64) - 1):
        for limit in (None, (1 << 64) - 1):
            add("opaque", msg(0, varint(n) + b"abcde"), limit)
    # 3. Numbers of every width, at every place.
    for i in range(8):
        w = [WIDTHS[(i + k) % 8] for k in range(5)]
        add("words", msg(3, vote(w, i)))
        add("words", msg(4, timeout_vote(b, w[:3], [1], i)))
        add("words", msg(5, heartbeat(w[:4], b"\x00", i)))
        add("words", msg(6, pair(w[0] & 0xFFFFFFFF, w[1], i)))
        add("words", msg(1, varint(w[0]) + b.qc([]) + b"\x00"))
    # 4. Vote maps: rings and trees, short and long sorts, repeated signers; the same in values that are dropped.
    for n in (0, 1, 2, 11, 12, 20, 21, 63, 64, 65, 66, 130):
        full, some = list(range(n)), BH.shuffled(n * 2, max(2, n), n)
        for kids in ([full, some] if n else [full]):
            for raw in (msg(1, b.tc(7, kids, full[::-1], None)[1:-1]), msg(1, b.tc(7, [], kids, None)[1:-1]), msg(4, timeout_vote(b, (1, 2, 3), kids)),
                        msg(2, signed(0) + BH.head() + varint(0) + b.qc(kids)), msg(2, signed(0) + BH.head(1) + b.tc(1, kids, kids, kids))):
                add("votes", raw)
                add("dropped", raw[:-1])
    # 5. Heartbeat snapshots.
    for stakes in (None, ([], []), ([4, 1, 4], [3]), ([], [6, 5, 6])):
        for extra in (None, [], [7, 6, 7]):
            for values in ([], [2, 1, 2]):
                add("snapshot", msg(5, heartbeat(snap=snapshot(stakes, extra, values))))
    for n in (11, 12, 20, 64, 65, 130):
        full, some = list(range(n)), BH.shuffled(n * 2, n, n)
        for kids in (full, full[::-1], some):
            raw = msg(5, heartbeat(snap=snapshot((kids, some), kids, full)))
            add("snapshot", raw)
            add("dropped", raw[:-1])
            add("snapshot", msg(5, heartbeat(snap=snapshot((full, kids), None, kids))))
    # 6. The samples.
    for name, raw in samples(b).items():
        for n in range(len(raw)):
            add("cut", raw[:n])
        for n in range(3000):
            add("limit/" + name, raw, n)
        for n in range(1, 60):
            add("refuse/" + name, raw, None, n)
    return out


def run_job(img, plain, job, patches=None):
    kind, raw, limit, refuse = job
    h = plain if refuse is None else Harness(img, patches, refuse)
    state, output, used, read, calls = h.decode(raw, limit)
    encoded = h.encode() if state == "ok" else None
    return state, "\t".join((
        kind, raw.hex() or "-", "-" if limit is None else str(limit), "-" if refuse is None else str(refuse), state, output,
        str(used), str(read), "-" if encoded is None else "=" if encoded == raw else encoded.hex(), GR.brief(calls)))


if __name__ == "__main__":
    raise SystemExit(GR.start(sys.modules[__name__]))
