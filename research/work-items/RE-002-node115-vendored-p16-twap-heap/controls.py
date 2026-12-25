#!/usr/bin/env python3
"""Controls for the TWAP heap packet (diagnostics only; the match itself is census.py --verify).

controls.py diff DIR ADDR LEN   bytes outside relocation fields that differ between #115 and each same-length,
                                same-mnemonic body of the objects in DIR
controls.py bodies DIR_P05 DIR_REVERSE   which registered p07/p16 second-band bodies each build holds, and how many
                                         bodies only one build has
"""
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("json_census", ROOT / "research/work-items/RE-010-alt-trading-state-json-decoders/census.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
md = Cs(CS_ARCH_X86, CS_MODE_64)


def diff(objdir, a, n):
    t = base.Target()
    tgt = t.read(a, n)
    ti = list(md.disasm(tgt, a))
    for p in base.objects(objdir, "p05_json"):
        for fn in base.Obj(p).funcs:
            if len(fn[1]) != n:
                continue
            body = fn[1]
            oi = list(md.disasm(body, a))
            if [x.mnemonic for x in ti] != [x.mnemonic for x in oi]:
                continue
            masked = {r[0] + i for r in fn[2] for i in range(4)}
            bad = [i for i in range(n) if i not in masked and body[i] != tgt[i]]
            print(base.demangle([fn[0]])[0][:120], "differing bytes outside relocations:", len(bad))
            for x, y in zip(ti, oi):
                lo, hi = x.address - a, x.address - a + x.size
                if any(lo <= d < hi for d in bad):
                    print("  ", hex(x.address), x.mnemonic, x.op_str, "| harness:", y.op_str)


def hashes(objdir):
    return {hashlib.sha256(fn[1]).hexdigest() for p in base.objects(objdir, "p05_json") for fn in base.Obj(p).funcs}


def bodies(d1, d2):
    a, b = hashes(d1), hashes(d2)
    for pk in ("RE-001-node115-foundation-p07-json-second-band", "RE-002-node115-vendored-p16-json-second-band"):
        ws = json.loads((ROOT / "research/work-items" / pk / "census.json").read_text())["windows"]
        print(pk, len(ws), "windows; p05 build holds", sum(w["body_sha256"] in a for w in ws),
              "; Reverse build holds", sum(w["body_sha256"] in b for w in ws))
    print("bodies only in the p05 build", len(a - b), "; only in the Reverse build", len(b - a))


if __name__ == "__main__":
    if sys.argv[1] == "diff":
        diff(sys.argv[2], int(sys.argv[3], 16), int(sys.argv[4]))
    else:
        bodies(sys.argv[2], sys.argv[3])
