"""Validate the request-expiry writer and its original sibling without duplicating coverage."""
from collections import deque
import importlib.util
from pathlib import Path
import re
import sys

import branches
import verify_counts

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-008-i3926-request-range-reports"
sys.path.insert(0, str(BASE))
spec = importlib.util.spec_from_file_location("original_range_proof", BASE / "verify_ranges.py")
request = importlib.util.module_from_spec(spec)
spec.loader.exec_module(request)
q, r, p, require = request.q, request.r, request.p, request.require
PRUNED = request.PRUNED
q.DIRECT[PRUNED] = "records10put_pruned"


def roots(funcs, app, plan):
    pending = deque()
    owners = set()
    for tag, row in request.SOURCES.items():
        key = tag + "_at"
        name, = [n for n in funcs if f"4diag{len(key)}{key}17h" in n]
        (obj, sec), = funcs[name]
        pc = app.symbols[name]
        body = app.body(pc, obj.sh[sec][5])
        (off, writer), = [(off, p.symbol(obj.symbol(i))) for off, (rel, i, add) in
                           obj.relocations(sec).items() if rel == 4 and add == -4 and
                           q.DIRECT[row] in obj.symbol(i)]
        linked = r.destination(body, pc, off)
        require(body[off-1] == 0xE8 and linked == app.symbols[writer], "linked caller")
        (owner, index), = funcs[writer]
        pending.append((row, writer, linked, owner, index))
        owners.add(writer)
        print("caller", key, hex(off-1), hex(row))
    decisions = {m[1] for line in plan.read_text().splitlines()
                 if (m := re.search(r"inlined into '([^']+7records(?:3put|10put_pruned)17h[^']+)'", line))}
    require(len(owners) == len(request.SOURCES) and owners <= decisions, "selected writers")
    return pending


def comparison(raw, fields, sites):
    ref = r.body(PRUNED)
    require([tuple(x) for x in sites] == list(q.stream.target().frame(PRUNED)["sites"]),
            "sweep exception ranges")
    placed = q.place(raw, PRUNED, fields)
    require(placed == ref, "full sweep placement")
    counts = p.compare(raw, ref, fields)
    require(not counts["raw_equal"] and counts["relocation_qualified"], "sweep relocation match")
    require((counts["bytes"], counts["relocation_bytes"], counts["raw_equal_bytes"],
             counts["equal_non_relocation_bytes"]) == (1558, 128, 1443, 1430), "sweep totals")
    ops = branches.decoded(placed)
    graph, incoming, jumps = branches.edges(ops)
    require((len(ops), len(jumps), len(fields), len(sites)) == (379, 52, 32, 11), "sweep counts")
    for pc, text in (
        (0x1B2, "mov rsi, qword ptr [r15 + 0x10]"),
        (0x218, "mov rsi, qword ptr [r15 + 0x10]"),
        (0x250, "mov qword ptr [r15 + 0x10], rsi"),
        (0x254, "test rbx, rbx"),
        (0x257, "je 0x31b"),
        (0x290, "mov r15, qword ptr [rsp]"),
        (0x297, "je 0x317"),
        (0x317, "mov rsi, qword ptr [r15 + 0x10]"),
        (0x31B, "cmp qword ptr [r15], rsi"),
    ):
        require(f"{ops[pc].mnemonic} {ops[pc].op_str}" == text, f"sweep operation {pc:#x}")
    require(incoming[0x31B] == {0x317, 0x257} and incoming[0x317] == {0x297}, "sweep join")
    require(0x257 in branches.reach(graph, 0) and 0x257 not in branches.reach(graph, 0, 0x250),
            "sweep length store")
    return counts, dict(instructions=len(ops), branches=jumps)


def inspect(folder, plan):
    body, doc = verify_counts.graph(folder, plan, request, PRUNED, roots, comparison)
    require(doc["helpers"][hex(request.REQUEST)] == r.sha((BASE / "bodies.bin").read_bytes()),
            "unchanged request writer")
    doc["paths"] = request.range_paths.callers(r, require)
    return body, doc
