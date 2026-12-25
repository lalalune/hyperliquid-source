"""Check disjoint sources and the two-way connection between code and table."""
from bisect import bisect_right
from types import SimpleNamespace
import re
import struct

import capstone as cs
from predict import check, project, solve

OFFSETS = (0, 8, 16, 24, 32)


def relative(b):
    s = b.secs[".rela.dyn"]
    return {a: (s["offset"] + 24*i + 16, v) for i, (a, k, v) in enumerate(struct.iter_unpack(
        "<QQq", b.data[s["offset"]:s["offset"]+s["size"]])) if k == 8}


def find_users(b, starts, slots):
    """Recheck every matched RIP-relative LEA from its enclosing indexed entry."""
    sec = b.secs[".text"]
    base = sec["address"]
    raw = b.data[sec["offset"]:sec["offset"]+sec["size"]]
    dec = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    cache, found, rows = {}, set(), []
    for match in re.finditer(rb'(?=[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])', raw):
        pos = match.start()
        pc = base + pos
        dst = pc + 7 + struct.unpack_from("<i", raw, pos+3)[0]
        if dst not in slots:
            continue
        head = starts[bisect_right(starts, pc) - 1]
        stop = b.fdes[head]["end"]
        if head not in cache:
            cache[head] = {p:(n, op, args) for p, n, op, args in dec.disasm_lite(raw[head-base:stop-base], head)}
        check(pc in cache[head] and cache[head][pc][:2] == (7, "lea"), "instruction boundary")
        found.add(dst)
        rows.append((dst, head, pc, raw[pos:pos+7].hex(), cache[head][pc][2]))
    check(len(rows) == 357 and len(cache) == 244 and len(found) == 54, "disjoint LEA census")
    return found, rows


def placement_inputs(b, frozen, compiler, fill):
    """No selected leaf, method array, raw unwind record or reciprocal addend can inform the solver."""
    raw, fdes = bytearray(b.data), dict(b.fdes)
    rel = relative(b)
    slots = {r["table"] for r in frozen["records"]}
    frames = {}
    def withhold(a, n):
        raw[a:a+n] = bytes([fill])*n
    for row in frozen["records"]:
        addr = row["table"]
        withhold(b._offset(".data.rel.ro", addr), 40)
        for off in (0, 24, 32):
            withhold(rel[addr+off][0], 8)
        for leaf in row["leaves"]:
            a = leaf["start"]
            withhold(b._offset(".text", a), b.fdes[a]["end"] - a)
            withhold(leaf["fde"], 20)
            withhold(leaf["search"], 8)
            frames[a] = {"end": b.fdes[a]["end"]}
    fdes.update(frames)
    opaque = SimpleNamespace(secs=b.secs, data=raw, fdes=fdes)
    layout, observed = project(opaque, frozen["anchors"])
    check(set(observed) == slots, "every primary table identified")
    second = solve(compiler, layout, frozen["anchors"], observed)
    check(second["records"] == frozen["records"], "plan under erasure")
    # Now remove the two shared conversion slots as well. This experiment takes
    # the unordered table inventory as given, and scans for independent users.
    for addr in slots:
        for off in (8, 16):
            withhold(rel[addr+off][0], 8)
    covered, lea = find_users(opaque, sorted(fdes), slots)
    exterior = [(v, a) for a, (_, v) in relative(opaque).items() if v in slots]
    check(covered | {v for v, _ in exterior} == slots and len(exterior) == 4,
          "exterior address witnesses")
    check(slots - covered == {0x63f7a20} and (0x63f7a20, 0x63f7a48) in exterior, "static object")
    lines = ["table\tkind\tfunction\tpc_or_slot\tbytes\toperands\n"]
    lines.extend(f"{v:#x}\tLEA\t{a:#x}\t{p:#x}\t{code}\t{op}\n" for v, a, p, code, op in lea)
    lines.extend(f"{v:#x}\tRELATIVE\t-\t{p:#x}\t-\t-\n" for v, p in sorted(exterior))
    return "".join(lines).encode()
