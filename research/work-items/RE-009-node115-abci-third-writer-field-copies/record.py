"""Static RE-009 census of the third Exchange-writer copies of abci field serializers (node #115).

The unregistered 7,009 B Exchange writer copy 0x3c13960 is called only from abci window 0x422ed40. Its two-level direct
callee tree holds per-CGU copies of rmp_serde serialize_field helpers whose earlier copies are registered abci windows,
each matched by a committed clean-room build. A copy here reuses its twin window source bytes only when all of these hold:
the FDE body has the twin size and instruction shape (branch/call targets and rip displacements masked); the key literal
(first rip-relative lea, length from mov edx imm) has the same bytes; every call destination is either a known CGU copy of
rmp write_str (bound by probe symbol in earlier packets) or is shape-equal to the twin callee at the same position; the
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

    seen, frontier = set(), [WRITER]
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
    print("writer", hex(WRITER), len(target.body(WRITER)), "B, two-level callee tree", len(seen), "functions")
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
                else:
                    ok = False
                    break
            if not ok:
                continue
            src = (ROOT / w["source"]["path"]).read_bytes()
            off = w["source"].get("offset", 0)
            body = src[off:off + w["source"].get("length", size)]
            ref = w["relocations"]
            rel = json.loads((ROOT / ref["path"]).read_text())
            for k in ref["pointer"]:
                rel = rel[k]
            if isinstance(rel, dict):
                rel = [rel]
            native = target.body(c)
            cmp = compare(body, native, rel)
            if not cmp["relocation_qualified"]:
                continue
            good = (w, pairs, body, rel, cmp)
            break
        if not good:
            rejected.append(dict(copy=hex(c), bytes=size, reason="same-key twin callees not shape-equal or body not qualified",
                                 key=repr(key[1]), twins=[w["id"] for w in same_key][:4]))
            continue
        w, pairs, body, rel, cmp = good
        refs = (len(rip_data_refs(target, c)), len(rip_data_refs(target, w["start"])))
        if refs != (1, 1):
            rejected.append(dict(copy=hex(c), bytes=size, reason="rip-relative data references other than the key", refs=refs))
            continue
        chain = abci_chain(target, c, reg["windows"], depth=4)
        records.append(dict(start=c, end=c + size, key=key[1].decode(), key_address=hex(key[0]), twin=w["id"],
                            twin_start=hex(w["start"]), source=w["source"], source_offset=w["source"].get("offset", 0),
                            source_body_sha256=sha(body), target_body_sha256=sha(native), relocations=rel,
                            comparison=dict((k, v) for k, v in cmp.items() if not isinstance(v, list)),
                            callee_pairs=pairs, rip_data_refs="key only", caller_chain=chain))
        print(hex(c), size, key[1].decode(), "twin", w["id"], cmp["raw_equal_bytes"], "raw-equal", pairs,
              "chain", [(p["path"], p["site"]) for p in chain])
    for r in rejected:
        print("not registered", r)
    print("registered", len(records), "copies", sum(r["end"] - r["start"] for r in records), "B; rejected", len(rejected))
    data = (json.dumps(dict(target_sha256=sha(target.data), writer=hex(WRITER), records=records, rejected=rejected),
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
