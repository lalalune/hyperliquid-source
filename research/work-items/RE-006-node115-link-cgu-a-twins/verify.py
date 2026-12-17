"""MIT. Static comparison of the cgu_a Slab::link twins with the matched cgu_b twins (node #115).

Usage (repo root):
  python3 research/work-items/RE-006-node115-link-cgu-a-twins/verify.py          check records.json
  python3 research/work-items/RE-006-node115-link-cgu-a-twins/verify.py --write  regenerate it
No build and no execution: reads the authenticated target bytes only.
"""
import bisect
import difflib
import importlib.util
import json
import re
import sys
from pathlib import Path

import capstone
import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "obws_census", ROOT / "research/work-items/RE-006-node115-orderbook-ws-thinlto/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

PAIRS = [  # (cgu_a target, matched cgu_b twin, event size)
    (0x23CD2D0, 0x58DF360, 0x2B8),
    (0x23CD700, 0x58DF790, 0x2C8),
]
REG = re.compile(r"\b(r[0-9]+[dwb]?|[re]?[abcd]x|[re]?[sd]i|[re]?bp|[abcd]l|[sd]il|bpl)\b")
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def insns(body, base):
    return list(MD.disasm(body, base))


def norm(ins, structural):
    out = []
    for i in ins:
        t = i.mnemonic + " " + i.op_str
        t = re.sub(r"rip( [+-] 0x[0-9a-f]+)?", "rip+R", t)
        if i.mnemonic.startswith("j") or i.mnemonic == "call":
            t = re.sub(r"0x[0-9a-f]+$", "T", t)
        if structural:
            t = REG.sub("R", t)
            t = re.sub(r"rsp \+ 0x[0-9a-f]+|rsp", "S", t)
        out.append(t)
    return out


def ndiff(a, b):
    return sum(1 for l in difflib.unified_diff(a, b, n=0, lineterm="")
               if l[:1] in "+-" and not l.startswith(("+++", "---")))


def direct_calls(ins):
    return [int(i.op_str, 16) for i in ins if i.mnemonic == "call" and re.fullmatch(r"0x[0-9a-f]+", i.op_str)]


def callers(data, text, ends, targets):
    a0, off, n = text["address"], text["offset"], text["size"]
    t = np.frombuffer(data, dtype=np.uint8, count=n, offset=off)
    idx = np.nonzero(t[:-5] == 0xE8)[0]
    rel = (t[idx + 1].astype(np.int64) | (t[idx + 2].astype(np.int64) << 8)
           | (t[idx + 3].astype(np.int64) << 16) | (t[idx + 4].astype(np.int64) << 24))
    rel = np.where(rel >= 1 << 31, rel - (1 << 32), rel)
    tg = a0 + idx + 5 + rel
    starts = sorted(ends)
    out = {}
    for f in targets:
        fns = set()
        for s in (a0 + idx[tg == f]).tolist():
            k = bisect.bisect_right(starts, s) - 1
            if k >= 0 and starts[k] <= s < ends[starts[k]]:
                fns.add(starts[k])
        out[f] = sorted(fns)
    return out


def build():
    data, text, ends = census.load_target()
    reg = byte_progress.load_registry(ROOT)
    rw = [w for w in reg["windows"] if w.get("target") == "node115"]

    def registered(s, e):
        return sorted(w["id"] for w in rw if w["start"] < e and w["end"] > s)

    every = [x for p in PAIRS for x in p[:2]]
    who = callers(data, text, ends, every)
    rows = []
    for a, b, ev in PAIRS:
        ba, bb = census.tbytes(data, text, a, ends[a]), census.tbytes(data, text, b, ends[b])
        ia, ib = insns(ba, a), insns(bb, b)
        ca, cb = direct_calls(ia), direct_calls(ib)
        imm = sorted({int(m, 16) for i in ia for m in re.findall(r"0x[0-9a-f]+", i.op_str)
                      if i.mnemonic == "imul"})
        rows.append({
            "cgu_a": hex(a), "cgu_a_end": hex(ends[a]), "cgu_a_size": ends[a] - a,
            "cgu_a_registered": registered(a, ends[a]),
            "cgu_b": hex(b), "cgu_b_size": ends[b] - b, "cgu_b_registered": registered(b, ends[b]),
            "event_size": hex(ev), "cgu_a_imul_immediates": [hex(x) for x in imm],
            "instructions": [len(ia), len(ib)],
            "exact_normalized_diff_lines": ndiff(norm(ia, False), norm(ib, False)),
            "structural_diff_lines": ndiff(norm(ia, True), norm(ib, True)),
            "cgu_a_callers": [hex(x) for x in who[a]], "cgu_b_callers": [hex(x) for x in who[b]],
            "direct_callees": [[hex(x), ends.get(x, x) - x] for x in ca],
            "cgu_b_direct_callees": [[hex(x), ends.get(x, x) - x] for x in cb],
        })
    return {"work_item": HERE.name, "target_sha256": census.TARGET_SHA256, "pairs": rows}


def main():
    res = build()
    text = json.dumps(res, indent=1, sort_keys=True) + "\n"
    for r in res["pairs"]:
        print(r["cgu_a"], r["cgu_a_size"], "vs", r["cgu_b"], r["cgu_b_size"], "insns", r["instructions"],
              "exact_diff", r["exact_normalized_diff_lines"], "structural_diff", r["structural_diff_lines"],
              "callers", r["cgu_a_callers"], r["cgu_b_callers"], "callees", r["direct_callees"],
              r["cgu_b_direct_callees"], "registered", r["cgu_a_registered"], r["cgu_b_registered"])
    path = HERE / "records.json"
    if "--write" in sys.argv:
        path.write_text(text)
        return 0
    if path.read_text() != text:
        print("records.json drift")
        return 1
    print("records.json reproduced")
    return 0


if __name__ == "__main__":
    sys.exit(main())
