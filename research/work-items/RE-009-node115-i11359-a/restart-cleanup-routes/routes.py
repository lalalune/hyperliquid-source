# SPDX-License-Identifier: MIT
"""Static reachability from restart LSDA landing pads."""
from pathlib import Path
import sys
from collections import Counter
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "restart-unwind-graph"))
from frames import frame, p, root, loc

resume = 0x63f0a50
panic = 0x64df4c0
tracks = (3389, 3401)
terminal = (resume, panic)


def paths(start, graph, stop):
    seen = set()
    todo = [start]
    while todo:
        x = todo.pop()
        if x in seen or x == stop:
            continue
        seen.add(x)
        todo.extend(graph[x])
    return seen


def audit(a, expected, redirect=False):
    f = frame(a)
    ins = {i.address-a:i for i in p.cs.disasm(p.raw(a), a)}
    calls = {}
    edges = {}
    for x, i in ins.items():
        r = p.references(i)
        if i.mnemonic == "call":
            calls[x] = r[1] if r else i.op_str
        if x < 2544:
            continue
        out = []
        if i.group(p.CS_GRP_JUMP):
            assert r and r[0] == "branch"
            out.append(r[1]-a)
        if i.mnemonic not in ("jmp","ret","ud2") and calls.get(x) not in terminal:
            out.append(x+i.size)
        edges[x] = out
    assert all(y in ins for v in edges.values() for y in v)
    for n, target in enumerate(expected):
        for x in (2249+12*n, tracks[n]):
            assert calls[x] == target
            assert ins[x-7].op_str == f"rdi, [rbp + {0x2278+184*n:#x}]"
    if redirect:
        # Substitute the next valid pad, preserving instruction boundaries.
        edges[2800] = edges[2792]
    for x,i in ins.items():
        if x >= 2544 or 2230 <= x <= 2309:
            p.record(i)
    rows = []
    for lo, size, pad, action in f["sites"]:
        selected = [x for x in calls if lo <= x+ins[x].size-1 < lo+size]
        print("site",lo,size,pad,action,[(x,ins[x].bytes.hex(),calls[x]) for x in selected])
        assert selected
        if not pad:
            continue
        reach = paths(pad, edges, None)
        ends = {x for x in reach if not edges[x]}
        assert ends and all(calls.get(x) == (panic if action else resume) for x in ends)
        must = [x for x in tracks if not paths(pad,edges,x) & ends]
        assert set(must) == reach.intersection(tracks)
        if len(must)==2:
            assert tracks[1] not in paths(pad,edges,tracks[0])
        assert all(x not in paths(y,edges,None) for x in must for y in edges[x])
        print("route",pad,"required",must,"exits",sorted(ends),"reachable calls",sorted(reach & calls.keys()))
        rows.append((lo,pad,action,tuple(must),tuple(sorted(ends)),tuple(sorted(reach & calls.keys()))))
    by_start = {r[0]:r[3] for r in rows}
    assert [by_start[x] for x in (2237,2249,2261,2273,2305)] == [tracks,tracks[1:],(),(),()], "tracker suffix"
    return rows


if __name__ == "__main__":
    import contextlib
    import io
    jump = next(p.cs.disasm(p.data[resume-4096:resume-4096+6], resume))
    assert jump.mnemonic == "jmp" and p.references(jump)[:2] == ("rip",0x64ee178)
    p.record(jump)
    assert loc.rel[panic] == ["R_X86_64_RELATIVE","1680cab"]
    assert loc.rel[0x64ee178][0] == "R_X86_64_JUMP_SLOT"
    assert "_Unwind_Resume@GCC_3.0" in loc.rel[0x64ee178]
    for slot in (panic,0x64ee178):
        print(hex(slot),*loc.rel[slot])
    sets = []
    for a, pair in zip(root, [(0x187a800,0x1880160),(0x484f530,0x4854c20)]):
        sets.append(audit(a,pair))
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                audit(a,pair,True)
        except AssertionError as err:
            assert str(err) == "tracker suffix"
            print("rejected redirected first tracker unwind",hex(a))
        else:
            raise AssertionError("accepted skip")
    assert sets[0] == sets[1]
    assert Counter((r[2],r[3]) for r in sets[0]) == {
        (0,tracks):30,(0,tracks[1:]):1,(0,()):3,(1,()):4}
    print("routes",len(sets[0]),sorted(Counter((r[2],r[3]) for r in sets[0]).items()))
