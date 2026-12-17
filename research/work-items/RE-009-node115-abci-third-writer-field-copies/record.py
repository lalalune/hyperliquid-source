"""Static RE-009 census of the third Exchange-writer copies of abci field serializers (node #115).

The unregistered 7,009 B Exchange writer copy 0x3c13960 is called only from abci window 0x422ed40. The two-level direct
callee trees of 0x3c13960 and of the abci writers 0x422ed40, 0x5480950 and 0x5481900 hold per-CGU copies of rmp_serde serialize_field helpers whose earlier copies are registered abci windows,
each matched by a committed clean-room build. A copy here reuses its twin window source bytes only when all of these hold:
the FDE body has the twin size and instruction shape (branch/call targets and rip displacements masked); the key literal
(first rip-relative lea, length from mov edx imm) has the same bytes; every call destination is either a known CGU copy of
rmp write_str (bound by probe symbol in earlier packets) or is shape-equal to the twin callee at the same position, or (tier 2) equal after collapsing nop encodings and the operand
size of cmp against memory while its direct callees have the same multiset of exact shapes (tier2_cross_check lists other
registered L1Map twin value callees that also pass tier 2, so a non-discriminating binding is visible); the
twin source body is relocation-qualified against the copy under the twin relocation list; and every direct caller path of
the copy ends in an abci window (abci_chain); and the key is the only rip-relative data reference in copy and twin. Copies that fail any check are listed with the reason and not registered.
Nothing executes the node binary.
"""
import argparse
import bisect
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
from dispatch import Target, compare, require, sha

_pspec = importlib.util.spec_from_file_location(
    "ptc_record", HERE.parent / "RE-009-node115-abci-atomic-ptc-rmp-serialize" / "record.py")
_ptc = importlib.util.module_from_spec(_pspec)
_pspec.loader.exec_module(_ptc)
abci_chain = _ptc.abci_chain

WRITER = 0x3C13960
ROOTS = (0x3C13960, 0x422ED40, 0x5480950, 0x5481900)
WRITE_STR = (0x57CF860, 0x25E8750, 0x41C6110)
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
OWN_PREFIX = "node115-fp-abci-third-writer-copy-"


def shape(target, addr, cache=dict()):
    if addr not in cache:
        out = []
        for i in MD.disasm(target.body(addr), addr):
            op = i.op_str
            if (i.mnemonic.startswith("j") or i.mnemonic == "call") and op.startswith("0x"):
                op = "T"
            out.append(i.mnemonic + " " + re.sub(r"rip [+-] 0x[0-9a-f]+", "rip+D", op))
        cache[addr] = out
    return cache[addr]


def info(target, addr):
    body = target.body(addr)
    ins = list(MD.disasm(body, addr))
    key, calls = None, []
    for k, i in enumerate(ins):
        if key is None and i.mnemonic == "lea" and "rip" in i.op_str:
            dest = i.address + i.size + int(i.op_str.split("rip ")[1].rstrip("]").replace(" ", ""), 16)
            n = [x for x in ins[max(0, k - 3):k + 4] if x.mnemonic == "mov" and x.op_str.startswith("edx, ")]
            key = (dest, target.read(dest, int(n[0].op_str.split(", ")[1], 16)) if n else None)
        if i.mnemonic in ("call", "jmp") and i.op_str.startswith("0x"):
            x = int(i.op_str, 16)
            if not addr <= x < addr + len(body):
                calls.append(x)
    return key, calls


def norm_shape(target, addr):
    """shape() with two codegen forms collapsed: all nop encodings, and the operand size of cmp against memory."""
    return ["nop" if x.startswith("nop") else re.sub(r"^cmp (dword|qword) ptr", "cmp W ptr", x) for x in shape(target, addr)]


def tier2(target, a, b):
    """Normalized shape equal and the direct callees of both have equal multisets of exact shapes."""
    if a not in target.fdes or b not in target.fdes or norm_shape(target, a) != norm_shape(target, b):
        return False
    sa = sorted(shape(target, z) for z in callees(target, a))
    sb = sorted(shape(target, z) for z in callees(target, b))
    return sa == sb


def rip_data_refs(target, addr):
    return [i.address for i in MD.disasm(target.body(addr), addr) if "rip" in i.op_str and i.mnemonic != "call"]


def key_bytes(target, addr):
    key = info(target, addr)[0]
    return key[1] if key else None


def callees(target, addr):
    body = target.body(addr)
    return sorted(set(int(i.op_str, 16) for i in MD.disasm(body, addr)
                      if i.mnemonic in ("call", "jmp") and i.op_str.startswith("0x")
                      and not addr <= int(i.op_str, 16) < addr + len(body) and int(i.op_str, 16) in target.fdes))


def build_source(w):
    """The twin window, or the first prior_candidate in its chain, whose source is not a placed-operand body."""
    while w is not None and w["source"]["path"].endswith("placed.bin"):
        w = w.get("prior_candidate")
    return w


def audit(write):
    target = Target()
    print("node #115", sha(target.data))
    reg = byte_progress.load_registry(ROOT)
    windows = [w for w in reg["windows"] if w["target"] == "node115" and not w["id"].startswith(OWN_PREFIX)]
    windows.sort(key=lambda w: w["start"])
    starts = [w["start"] for w in windows]

    def own(a):
        i = bisect.bisect_right(starts, a) - 1
        return windows[i] if i >= 0 and windows[i]["start"] <= a < windows[i]["end"] else None

    seen, frontier = set(), list(ROOTS)
    for _ in range(2):
        nxt = []
        for f in frontier:
            for c in callees(target, f):
                if c not in seen:
                    seen.add(c)
                    nxt.append(c)
        frontier = nxt
    twins_by_size = dict()
    for w in windows:
        if w["component"] == "abci" and w["start"] in target.fdes and len(target.body(w["start"])) == w["end"] - w["start"]:
            twins_by_size.setdefault(w["end"] - w["start"], []).append(w)
    twin_values = dict((w["id"], [x for x in info(target, w["start"])[1] if x not in WRITE_STR and x in target.fdes])
                       for ws in twins_by_size.values() for w in ws if w["end"] - w["start"] in (280, 286, 289, 295, 298))
    print("roots", [(hex(r), len(target.body(r))) for r in ROOTS], "two-level callee tree", len(seen), "functions")
    records, rejected = [], []
    for c in sorted(seen):
        if own(c):
            continue
        size = len(target.body(c))
        cands = [w for w in twins_by_size.get(size, []) if shape(target, w["start"]) == shape(target, c)]
        if not cands:
            continue
        key, calls = info(target, c)
        same_key = [w for w in cands if key and key[1] and key_bytes(target, w["start"]) == key[1]]
        if not same_key:
            rejected.append(dict(copy=hex(c), bytes=size, reason="no shape twin with the same key", key=repr(key[1] if key else None),
                                 twin_keys=sorted(set(repr(key_bytes(target, w["start"])) for w in cands))[:6]))
            continue
        good = None
        for w in same_key:
            _, tcalls = info(target, w["start"])
            if len(tcalls) != len(calls):
                continue
            pairs = []
            ok = True
            for a, b in zip(calls, tcalls):
                if a in WRITE_STR and b in WRITE_STR:
                    pairs.append((hex(a), hex(b), "rmp write_str copy"))
                elif a in target.fdes and b in target.fdes and shape(target, a) == shape(target, b):
                    pairs.append((hex(a), hex(b), "shape-equal callee, %d B" % len(target.body(a))))
                elif tier2(target, a, b):
                    pairs.append((hex(a), hex(b), "tier-2 callee (normalized shape, equal callee shapes), %d B" % len(target.body(a))))
                else:
                    ok = False
                    break
            if not ok:
                continue
            b = build_source(w)
            if b is None or b["start"] != w["start"] or b["end"] != w["end"]:
                continue
            src = (ROOT / b["source"]["path"]).read_bytes()
            off = b["source"].get("offset", 0)
            body = src[off:off + b["source"].get("length", size)]
            ref = b["relocations"]
            rel = json.loads((ROOT / ref["path"]).read_text())
            for k in ref["pointer"]:
                rel = rel[k]
            if isinstance(rel, dict):
                rel = [rel]
            native = target.body(c)
            cmp = compare(body, native, rel)
            if not cmp["relocation_qualified"]:
                continue
            good = (w, pairs, body, rel, cmp, b)
            break
        if not good:
            rejected.append(dict(copy=hex(c), bytes=size, reason="same-key twin callees not shape-equal or body not qualified",
                                 key=repr(key[1]), twins=[w["id"] for w in same_key][:4]))
            continue
        w, pairs, body, rel, cmp, b = good
        t2 = [p for p in pairs if p[2].startswith("tier-2")]
        cross = []
        if t2:
            others = sorted(set(x for v in twin_values.values() for x in v))
            cross = [dict(copy_callee=p[0], twin_callee=p[1],
                          also_tier2_equal_to=[hex(o) for o in others if o != int(p[1], 16) and tier2(target, int(p[0], 16), o)])
                     for p in t2]
        refs = (len(rip_data_refs(target, c)), len(rip_data_refs(target, w["start"])))
        if refs != (1, 1):
            rejected.append(dict(copy=hex(c), bytes=size, reason="rip-relative data references other than the key", refs=refs))
            continue
        chain = abci_chain(target, c, reg["windows"], depth=4)
        records.append(dict(start=c, end=c + size, key=key[1].decode(), key_address=hex(key[0]), twin=w["id"],
                            twin_start=hex(w["start"]), source=b["source"], source_offset=b["source"].get("offset", 0),
                            source_body_sha256=sha(body), target_body_sha256=sha(native), relocations=rel,
                            comparison=dict((k, v) for k, v in cmp.items() if not isinstance(v, list)),
                            callee_pairs=pairs, tier2_cross_check=cross, rip_data_refs="key only", caller_chain=chain))
        print(hex(c), size, key[1].decode(), "twin", w["id"], cmp["raw_equal_bytes"], "raw-equal", pairs,
              "chain", [(p["path"], p["site"]) for p in chain])
    for r in rejected:
        print("not registered", r)
    print("registered", len(records), "copies", sum(r["end"] - r["start"] for r in records), "B; rejected", len(rejected))
    data = (json.dumps(dict(target_sha256=sha(target.data), writer=hex(WRITER), roots=[hex(r) for r in ROOTS], records=records, rejected=rejected),
                       indent=1) + "\n").encode()
    path = HERE / "compiled.json"
    if write:
        path.write_bytes(data)
    require(path.read_bytes() == data, "compiled.json")
    print("compiled.json", sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    audit(parser.parse_args().write)
