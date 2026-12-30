# SPDX-License-Identifier: MIT
"""Audit the caller, the new callee and each retained reply reference."""
from collections import Counter
import csv
import io
import struct

from stage import OWNER, need
from links import Probe, relative, formatter, refused


def checked_import(elf, plt):
    code = elf.read(plt, 6)
    need(code[:2] == b"\xff\x25", "expected PLT jump")
    slot = relative(elf, plt + 2)
    info, = (i for at, i, _ in elf.rela(".rela.plt") if at == slot)
    need(info & 0xffffffff == 7, "expected jump slot")
    symbols = elf.sec[".dynsym"]
    offset = symbols[4] + 24 * (info >> 32)
    name, = struct.unpack_from("<I", elf.b, offset)
    need(elf.name(elf.rows[symbols[6]][4] + name) == "_Unwind_Resume", "wrong import")


def check_site(p, start, offset, kind, dest, prior):
    """Return the identity in the new link, before interpreter bindings."""
    at = start + offset
    actual, ref, add = p.refs[at]
    need(kind == actual, f"relocation kind at {offset}")
    site = relative(p.elf, at)
    if kind == 2:
        data = prior["DATA"][dest]
        need(ref[3] + add + 4 == site and p.elf.read(site, len(data)) == data,
             "reset argument")
        return "reset name" if data == b"reset_counters" else "timing constants"
    if kind == 9:
        key, = [k for k, (slot, _) in prior["SLOTS"].items() if slot == dest]
        # A zero/unresolved symbol or slot must fail here. The graph's
        # compiler flags allow undefined symbols at external boundaries.
        p.local(at)
        need(ref[2] == p.text and key in ref[0], f"missing clock or lock at {offset}")
        return key
    need(kind == 4, "unknown reference")
    if ref[0] == "_Unwind_Resume":
        need(dest == prior["DIRECT"]["_Unwind_Resume"], "resume binding")
        checked_import(p.elf, site)
        return "resume"
    role, = [key for key, value in prior["DIRECT"].items() if value == dest]
    local = p.local(at)
    need(any(role in n and z == 6 for n, z in p.functions[local]), "wrong delegate")
    need(p.elf.read(local, 2) == b"\xff\x25", "delegate must tail jump")
    k, external, delta = p.refs[local + 2]
    expected = role[1:-2] + "_ext"
    need(k == 9 and delta == -4 and external[0] == expected and external[2] == 0,
         f"changed delegate {expected}")
    return expected


def hit(p, va):
    result = p.measure(p.nodes[va], va)
    need(result.matched and result.unwind == "equal", f"owner {va:x}")
    return result


def audit(v, elf, image, native, prior, report, *, expanded=False):
    p = Probe(v, elf, image, native)
    direct = p.direct(False)
    with (OWNER / "direct.tsv").open() as f:
        rows = [r for r in csv.DictReader(f, delimiter="\t") if r["probe"] == v.CRATE]
    old = {int(r["target"], 16) for r in rows if r["fixed"] != "-" and r["fixed_equal"] == r["fixed"]}
    need({int(r["target"], 16) for r in rows} == set(direct), "different direct graph")
    need(len(old) == 36 and sum(map(len, p.sites.values())) == 95, "direct references")
    expected = old | {prior["ENTRY"]}
    if expanded:
        import owners
        expected.add(owners.DISPLAY)
    need({va for va, rec in direct.items() if rec.matched} == expected,
         "different direct match set")
    need(sum(map(len, p.outside.values())) == 22, "allocator references")
    start = p.nodes[prior["ENTRY"]]
    body = hit(p, prior["ENTRY"])
    need(p.sites[prior["ENTRY"]] == ["task+2795"], "unexpected caller")
    at = p.at["task+2795"]
    need(p.refs[at][0] == 9 and p.local(at) == start, "unbound reply")
    need((report["compiler"]["name"], 1729) in p.functions[start], "different definition")
    emitted = bytes.fromhex(report["compiler"]["body"])
    occupied = {pos for off, _, _ in report["model_fields"] for pos in range(off, off + 4)}
    linked = elf.read(start, body.length)
    need(all(a == b for i, (a, b) in enumerate(zip(linked, emitted, strict=True))
             if i not in occupied), "linked fixed bytes")
    fields = report["model_fields"]
    need(p.fields(start, body.length) == [(o, k) for o, k, _ in fields], "linked fields")
    roles = [check_site(p, start, *row, prior) for row in fields]
    # The symbol, the compiler's relocation and the link's slot must
    # agree. Lose one slot at a time, then exchange two valid helpers.
    got = [at] + [start + o for o, k, _ in fields if k == 9]
    for site in got:
        slot = relative(elf, site)
        original = p.slots.pop(slot)
        try:
            refused(p.local, site)
        finally:
            p.slots[slot] = original
    a, b = [relative(elf, start + off) for off in (211, 337)]
    need(p.slots[a] != p.slots[b], "different clock and unlock slots")
    p.slots[a], p.slots[b] = p.slots[b], p.slots[a]
    try:
        refused(p.local, start + 211)
        refused(p.local, start + 337)
    finally:
        p.slots[a], p.slots[b] = p.slots[b], p.slots[a]
    print(len(got), "unbound references and switched clock / unlock rejected")
    print("reply references", dict(Counter(roles)))
    print("RPC direct", len(old), "->", len(expected), "of", len(direct))
    print("linked reply raw", body.raw, "fixed", body.fixed, "unwind", body.unwind)
    need(body.fixed == 1653, "wrong field width")

    inspect = (0x5a4c110, 0x5a8c110, 0x5a8e750, 0x5a4fa00,
               0x5b4c550, 0x5aaa0c0, 0x53d57b0)
    dests = set()
    for va in inspect:
        hit(p, va)
        dests.update(p.children(va))
    formatter(p)
    required = {0x5a8e3c0, 0x5a4d200, 0x5a59fb0, 0x5a8d7c0, 0x5a8b3e0, 0x1689420, 0x1680500}
    need(required <= dests, "missing owner or formatter")
    for va in required:
        hit(p, va)
    if expanded:
        dests.update(owners.inspect(p, checked_import))
    text = io.StringIO()
    w = csv.writer(text, delimiter="\t", lineterminator="\n")
    w.writerow(["target", "sites", "length", "target_length", "fixed_equal", "fixed", "unwind"])
    for va in sorted({*direct, *dests}):
        m = p.measure(p.nodes[va], va)
        counts = (m.equal, m.fixed) if m.length == m.extent else ("-", "-")
        w.writerow([f"{va:x}", ",".join(p.sites[va]), m.length, m.extent, *counts, m.unwind])
    from local_replay import replay
    replay(p, start, report, prior)
    return text.getvalue().encode()
