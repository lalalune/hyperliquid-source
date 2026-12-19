#!/usr/bin/env python3
"""For each registered window, compare every direct call target in #115 with the harness callee of the same relocation.

callees.py OBJDIRS   prints one row per call: window, #115 callee, harness and #115 lengths, EQUAL/DIFF outside relocations.
"""
import importlib.util, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("packet_census", HERE / "census.py")
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)
C = P.C

t = C.Target()
objs = [C.Obj(p) for p in P.objects(sys.argv[1], None)]
funcs = {}
for o in objs:
    for f in o.funcs:
        funcs.setdefault(f[0], f)
doc = json.loads((HERE / "census.json").read_text())
pool = (HERE / "bodies.bin").read_bytes()
equal = total = 0
for w in doc["windows"]:
    body = pool[w["offset"]:w["offset"] + w["end"] - w["start"]]
    f = next(f for o in objs for f in o.funcs if f[1] == body)
    for off, kind, sym, _ in f[2]:
        if kind in C.GOT:
            continue
        dest = w["start"] + off + 4 + struct.unpack("<i", t.read(w["start"] + off, 4))[0]
        callee = funcs[sym.name]
        n, tn = len(callee[1]), t.fde.get(dest, 0) - dest
        masked = {x + i for x, *_ in callee[2] for i in range(4)}
        target = t.read(dest, n)
        same = n == tn and all(callee[1][i] == target[i] for i in range(n) if i not in masked)
        equal += same
        total += 1
        print(f"0x{w['start']:x}\t0x{dest:x}\t{n}\t{tn}\t{'EQUAL' if same else 'DIFF'}\t{C.demangle([sym.name])[0][:120]}")
print(f"callees equal outside relocations: {equal} of {total}")
