#!/usr/bin/env python3
"""Run the eight drop functions of #115 that the codecs call only while unwinding.

Each value is first built by the target's own decoder (0x5821940 for pages, 0x4eff5f0 for streamed blocks), so its
buffers, maps and shared pointers are the target's. Then the drop function runs on it. Every buffer below the value must
be freed once with its size; what the function does not own must stay: the vector around a pair, the shared allocation
around a block or an attachment list, and an attachment that something else still holds.

Columns: `kind` is value, copy, and how many attachments are held elsewhere; `output` how many of the decoder's
allocations were freed; `calls` the allocator calls of the drop alone (f: free with that size).

  verify.py            regenerate and compare vectors.tsv and verification.json
  verify.py --write    write both
"""
import hashlib
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKET = ("RE-005-i3907-limited-decode-emulation", "2464f7c84cd84acd4a1f6c941bfe2c35583b14fd9c88b6ea5bdfbc21b9239e8f")

path = ROOT / "research/work-items" / PACKET[0] / "verify.py"
if hashlib.sha256(path.read_bytes()).hexdigest() != PACKET[1]:
    raise SystemExit("harness digest changed: %s" % path)
spec = importlib.util.spec_from_file_location("i3907_LD", path)
LD = importlib.util.module_from_spec(spec)
spec.loader.exec_module(LD)
MS, GR, BS, BH, KM, X = LD.MS, LD.GR, LD.BS, LD.BH, LD.KM, LD.X

PAIRS = {"lower": 0x22FAA70, "middle": 0x2A95010, "upper": 0x57D7100}
PAGE = 0x57E1AB0
LISTS = {"lower": 0x2AA0EC0, "upper": 0x4F2F630}
BLOCKS = {"lower": 0x2AC2F30, "upper": 0x4F353A0}
SCOPE = {
    **{at: "drop of a key-value row, " + copy for copy, at in PAIRS.items()}, PAGE: "drop of a page",
    **{at: "drop of a shared attachment list's content, " + copy for copy, at in LISTS.items()},
    **{at: "drop of a shared block's content, " + copy for copy, at in BLOCKS.items()},
}
RELATIVE = {}
DISCOVERED = (0x2AB8E20, 0x2AB37B0)  # drop of a block parent and of a timeout certificate, lower copies
HEADER = "case\tkind\tinput\tlimit\trefuse\tstatus\toutput\tcalls"
varint = KM.varint


class Harness(LD.Harness):
    def __init__(self, img, patches=None, refuse=None):
        super().__init__(img, patches, refuse)
        self.m.real |= frozenset((*SCOPE, *DISCOVERED))
        self.m.memory.statics.update(RELATIVE)

    def words(self, at, n):
        return struct.unpack("<%dQ" % n, self.m.memory.bytes_at(at, 8 * n))

    def decode(self, name, raw):
        """Decode one value; its address."""
        self.start(raw)
        mem, decoder = self.m.memory, LD.ENTRIES[name][2]
        if decoder in LD.SLICE:
            self.go("decode", decoder, {X.RDI: LD.RES, X.RSI: KM.INPUT, X.RDX: len(raw), X.RCX: 0, X.R8: 0})
            failed = mem.read(LD.RES, 8) == 1
        else:
            mem.put_bytes(KM.DEC, struct.pack("<QQQQQ", 0, 0, KM.INPUT, len(raw), 0))
            self.go("decode", decoder, {X.RDI: LD.RES, X.RSI: KM.DEC})
            failed = mem.read(LD.RES, 1) != KM.TAG_OK
        if failed:
            raise X.Halt("input rejected")
        self.events = []
        return LD.RES + 8


def attachment(h, arc):
    """The buffer of one attachment (counts, then a byte vector), if it has one."""
    _, _, cap, ptr, _ = h.words(arc, 5)
    return (ptr,) if cap and ptr else ()


def owned(h, at):
    """All allocations of a shared attachment list: 40-byte rows of a hash and a shared attachment."""
    _, _, cap, ptr, n = h.words(at, 5)
    arcs = [h.words(ptr + 40 * i + 32, 1)[0] for i in range(n)]
    return {at, *([ptr] if cap else []), *arcs, *(p for arc in arcs for p in attachment(h, arc))}


# inputs ------------------------------------------------------------------------------------------------
def rows(*lengths):
    return b"\x00" + varint(len(lengths)) + b"".join(varint(n) + b"k" * n + varint(k) + b"v" * k for n, k in lengths)


def cases():
    out = []
    pages = [rows(), rows((0, 0)), rows((3, 0)), rows((0, 5)), rows((3, 5)), rows((1, 2), (0, 0), (300, 1), (4, 0)),
             rows(*((i % 3, i % 4) for i in range(24)))]
    for raw in pages:
        out += [("pair:" + copy, raw, None, None) for copy in PAIRS]
        out.append(("page", raw, None, None))
    out.append(("page", b"\x01", None, None))
    b = BH.Build()
    quorums = [varint(0) + b.qc(kids) for kids in ([], [1], [2, 1, 2], range(40), range(250))]
    timeouts = [b.tc(7, qc, timed, extra) for qc, timed, extra in (([], [], None), ([3, 1], [5], None), ([], [5, 4], [9]), ([1], [], []),
                                                                   (range(250), [1], None), ([1], range(250), None), ([1], [2], range(250)),
                                                                   (range(250), range(250), range(250)))]
    parents = quorums + timeouts
    blocks = [BS.signature(1) + BH.head(k % 3, 119, 1) + parent + b"\x00" for k, parent in enumerate(parents)]
    blocks += [BS.signature(1) + BH.head(1, 119, 1) + quorums[1] + GR.proof(b, parent=parent) for parent in parents]
    blocks += [BS.signature(1) + BH.head(1, 119, 1) + quorums[1] + b"\x01" + BS.signature(1) + BH.head(k, 5, 7) + quorums[1] + b.qc(kids)
               for k, kids in ((0, []), (2, [1]), (1, range(250)))]
    for raw in blocks:
        out += [("block:" + copy, b"\x00" + raw + b"\x00", None, None) for copy in BLOCKS]
    for lengths in ((), (0,), (3,), (0, 3, 251), (1,) * 9):
        for held in range(min(len(lengths), 3) + 1):
            out += [("list:%s:%d" % (copy, held), b"\x00" + blocks[0] + b"\x01" + GR.attachments(lengths), None, None) for copy in LISTS]
    return out


def run_job(img, plain, job, patches=None):
    kind, raw, _, _ = job
    h, mem = plain, plain.m.memory
    what, copy, held = (kind.split(":") + ["", "0"])[:3] if ":" in kind else (kind, "", "0")
    if what in ("pair", "page"):
        at = h.decode("page2", raw)
        before = dict(h.sizes)
        cap, ptr, n = h.words(at, 3)
        if what == "page":
            h.go("drop", PAGE, {X.RDI: at})
            keep = set()
        else:
            for i in range(n):
                h.go("drop", PAIRS[copy], {X.RDI: ptr + 32 * i})
            keep = {ptr} if cap else set()
    else:
        at = h.decode("stream", raw)
        before = dict(h.sizes)
        block, rows_at = h.words(at, 2)
        inside = owned(h, rows_at) if rows_at else set()
        if what == "block":
            h.go("drop", BLOCKS[copy], {X.RDI: block})
            keep = {block, *inside}
        else:
            _, _, _, ptr, n = h.words(rows_at, 5)
            shared = [mem.read(ptr + 40 * i + 32, 8) for i in range(int(held))]
            for arc in shared:
                mem.write(arc, 8, 2)
            h.go("drop", LISTS[copy], {X.RDI: rows_at})
            if any(mem.read(arc, 8) != 1 for arc in shared):
                raise X.Halt("count of a held attachment")
            keep = {p for p in before if p not in inside} | {rows_at} | {p for arc in shared for p in (arc, *attachment(h, arc))}
    if set(h.sizes) != keep:
        raise X.Halt("kept %s, expected %s" % (sorted(h.sizes), sorted(keep)))
    if any(not e.startswith("dealloc(") for e in h.events):
        raise X.Halt("not only frees")
    return "ok", "\t".join((kind, raw.hex(), "-", "-", "ok", "%d of %d" % (len(h.events), len(before)), GR.brief(";".join(h.events) or "-")))


if __name__ == "__main__":
    raise SystemExit(GR.start(sys.modules[__name__]))
