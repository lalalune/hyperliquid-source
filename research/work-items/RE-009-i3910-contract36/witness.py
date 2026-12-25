"""Checked #115 call edges, x86 operand witnesses and register/stack def-use."""
from bisect import bisect_right
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path("research/work-items")
OLD = ROOT / "RE-009-i3910-evm-receivers"
sys.path.insert(0, str(OLD.resolve()))
from proof import (
    DEC, ENCODE, EVEN, JOURNAL, ODD, SHARED, TARGET, direct, flow, guards, methods,
    origins, read_binary, require, sha, straight, table_ref, verify_ops, via_rip,
)
import consumers
import dispatch

ACCOUNT, COMMIT = 0x38c2a40, 0x38c3240
INSTALL, SETUP, BUILD = 0x434d2c0, 0x434bda0, 0x4325cd0
UPDATE, STORE, ROTATE = 0x3c28a90, 0x3d48af0, 0x452a3e0
LEGACY, PIN, READ, ELEMENT = 0x5bde030, 0x3d5e960, 0x3d48830, 0x3c29210
RELEASE, ALLOC, FREE = 0x5bde820, 0x6355830, 0x635de30
EMPTY_HASH = bytes.fromhex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")


def check(b, start, ops, calls=(), cuts=None, regs=(), spills=(), blocks=()):
    g = flow(b, start)
    verify_ops(g, ops)
    for off, target in calls:
        direct(g, off, target)
    for off, reg, source, name in regs:
        origins(g, off, reg, [(source, name)])
    for off, slot, writer in spills:
        require(g.spills(start + off, slot)[0] == [start + writer],
                f"{start+off:#x} reaching stack writer for +{slot:#x}")
    for lo, hi in blocks:
        straight(g, lo, hi)
    dom = guards(g, cuts or {})
    return dict(fde=hex(start), ops=len(ops),
                callees={hex(start + off): (hex(t) if type(t) is int else t) for off, t in calls},
                definitions=[[hex(start + off), r, hex(start + s) if s else "entry", q]
                             for off, r, s, q in regs],
                stack=[[hex(start + off), hex(slot), hex(start + writer)] for off, slot, writer in spills],
                straight=[[hex(start + lo), hex(start + hi)] for lo, hi in blocks], guards=dom)


def exclude(b, start, src, dest, avoid, stop=()):
    """All paths from the specified edge until return, exceptional exit or explicit loop boundary."""
    g = flow(b, start)
    require(start + dest in g.succ[start + src] and start + src in g.live, "missing edge")
    work, visited = [start + dest], set()
    while work:
        pc = work.pop()
        if pc - start in stop or pc in visited:
            continue
        require(pc - start not in avoid, f"{pc:#x} unexpectedly reachable")
        visited.add(pc)
        work.extend(g.succ[pc])
    return dict(edge=[hex(start + src), hex(start + dest)], visited=len(visited),
                excludes=[hex(start + off) for off in avoid], stops=[hex(start + off) for off in stop])


def incoming(b):
    """Scan each text byte. Validate candidate instructions against their enclosing FDEs."""
    t = b.image
    expected = {
        COMMIT: [(0x433e7a0, 0x4938)],
        ACCOUNT: [(COMMIT, 0x1ad)],
        INSTALL: [(SETUP, slot) for slot in (0x30, 0x46, 0x61)],
        UPDATE: [(ACCOUNT, 0x217), (INSTALL, 0x2d8)],
        STORE: [(UPDATE, 0x280)],
        ROTATE: [(STORE, 0x350)],
        JOURNAL: [(ROTATE, 0x13c)],
        ENCODE: [(STORE, 0x3de), (STORE, 0x4fd)],
    }
    slots = {k: v for k, (typ, v) in b.rela.items() if typ == 8 and v in expected}
    require(slots == {0x64e9530: ACCOUNT, 0x64e9538: COMMIT}, "caller slot coverage")
    owners = sorted(t.fdes)
    text = t.secs[".text"]
    base = text["address"]
    data = b.read(".text", base, text["size"])
    found = {k: [] for k in expected}
    for m in re.finditer(rb"(?=([\xe8\xe9]|\xff[\x15\x25]))", data):
        j = m.end(1)
        if j + 4 > len(data):
            continue
        target = base + j + 4 + struct.unpack_from("<i", data, j)[0]
        if j - m.start() == 2:
            target = slots.get(target)
        if target not in expected:
            continue
        pc = base + m.start()
        start = owners[bisect_right(owners, pc) - 1]
        require(t.fdes[start]["end"] >= base + j + 4, "unowned edge")
        site = next((i for i in b.decode(start) if i.address == pc), None)
        require(site and site.mnemonic == "call" and b.dest(site) == target, "ambiguous edge")
        found[target].append((start, pc - start))
    require(expected == found, "direct/slot call coverage")
    return {hex(k): [[hex(a), hex(a + off)] for a, off in edges] for k, edges in found.items()}


def const_pair(b, start, lo, hi):
    ins = {i.address - start: i for i in b.decode(start)}
    pointers = [via_rip(ins[off]) for off in (lo, hi)]
    require(all(x is not None for x in pointers), "constant addressing mode")
    require(b"".join(b.read(".rodata", x, 16) for x in pointers) == EMPTY_HASH, "empty-code hash")
    return [hex(x) for x in pointers]
