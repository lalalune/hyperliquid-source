"""RE-005: callers and data references of the 65 serialization windows in node #115.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  frontier.py           print the census and compare it with census.json
  frontier.py --write   write census.json

Edges are measured, not inferred: direct call/jmp rel32 at a decoded instruction boundary,
call/jmp through a .got slot whose R_X86_64_RELATIVE addend is a window start, and other
R_X86_64_RELATIVE words (vtables, tables) that hold a window start. The window set is the
records of RE-005-node115-bincode-fork-unwind-records. Registry status is read from
research/byte-windows.json and its shards. The target is parsed, never executed.
"""
import argparse
import bisect
import collections
import json
import runpy
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
UNWIND = HERE.parent / "RE-005-node115-bincode-fork-unwind-records"
PARTITION = HERE.parent / "RE-005-node115-bincode-fork-cross-cgu-identity/records.json"
RELATIVE = 8


def registry():
    out = {}

    def walk(node, name):
        if isinstance(node, dict):
            if isinstance(node.get("start"), int) and isinstance(node.get("end"), int) and "id" in node:
                out[(node["start"], node["end"])] = node.get("component")
            else:
                for v in node.values():
                    walk(v, name)
        elif isinstance(node, list):
            for v in node:
                walk(v, name)
    for shard in [ROOT / "research/byte-windows.json"] + sorted((ROOT / "research/byte-windows").glob("*.json")):
        walk(json.loads(shard.read_text()), shard.name)
    return out


def census():
    v = runpy.run_path(str(UNWIND / "verify.py"))
    target = v["Target"]((ROOT / v["TARGET"]).read_bytes())
    data, secs = target.data, target.secs
    text = secs[".text"]
    ta, to, ts = text["address"], text["offset"], text["size"]
    windows = {int(r["start"], 16): r["size"] for r in json.loads((UNWIND / "records.json").read_text())["windows"]}
    starts = sorted(target.fdes)

    def owner(addr):
        i = bisect.bisect_right(starts, addr) - 1
        if i < 0:
            return None
        s = starts[i]
        return s if addr < s + target.fdes[s]["range"] else None
    rela = secs[".rela.dyn"]
    got = secs[".got"]
    slots, words = {}, collections.defaultdict(list)
    for pos in range(rela["offset"], rela["offset"] + rela["size"], 24):
        off, info, add = struct.unpack_from("<QQq", data, pos)
        if info & 0xffffffff == RELATIVE and add in windows:
            if got["address"] <= off < got["address"] + got["size"]:
                slots[off] = add
            else:
                words[add].append(off)
    body = data[to:to + ts]
    sites = collections.defaultdict(set)
    for op in (0xe8, 0xe9):
        i = body.find(bytes([op]))
        while 0 <= i <= len(body) - 5:
            dest = ta + i + 5 + struct.unpack_from("<i", body, i + 1)[0]
            if dest in windows and owner(ta + i) is not None:
                sites[owner(ta + i)].add(ta + i)
            i = body.find(bytes([op]), i + 1)
    for pat in (b"\xff\x15", b"\xff\x25"):
        i = body.find(pat)
        while 0 <= i <= len(body) - 6:
            slot = ta + i + 6 + struct.unpack_from("<i", body, i + 2)[0]
            if slot in slots and owner(ta + i) is not None:
                sites[owner(ta + i)].add(ta + i)
            i = body.find(pat, i + 1)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    edges = collections.defaultdict(list)
    for fde, at in sites.items():
        code = data[to + fde - ta:to + fde - ta + target.fdes[fde]["range"]]
        for ins in md.disasm(code, fde):
            if ins.address not in at or ins.mnemonic not in ("call", "jmp"):
                continue
            if ins.bytes[0] in (0xe8, 0xe9):
                dest, how = ins.address + ins.size + struct.unpack_from("<i", ins.bytes, 1)[0], ins.mnemonic
            else:
                dest, how = slots[ins.address + ins.size + struct.unpack_from("<i", ins.bytes, 2)[0]], ins.mnemonic + "-got"
            edges[fde].append([hex(ins.address), how, hex(dest)])
    reg = registry()
    partition = {int(x["start"], 16): x["category"] for x in
                 json.loads(PARTITION.read_text())["cross_cgu_location_100_partition"]["fdes"]}
    callers = []
    for fde in sorted(edges):
        size = target.fdes[fde]["range"]
        callers.append(dict(start=hex(fde), size=size, inside_window_set=fde in windows,
                            registered_component=reg.get((fde, fde + size)),
                            location_partition=partition.get(fde), edges=sorted(edges[fde])))
    refs = {hex(k): sorted(hex(o) for o in v) for k, v in sorted(words.items())}
    return dict(windows=len(windows), got_slots={hex(k): hex(v) for k, v in sorted(slots.items())},
                data_references=refs, callers=callers)


def summary(doc):
    out = [s for s in doc["callers"] if not s["inside_window_set"]]
    c = collections.Counter((s["registered_component"] or "unregistered", bool(s["location_partition"])) for s in out)
    b = collections.Counter()
    for s in out:
        b[(s["registered_component"] or "unregistered", bool(s["location_partition"]))] += s["size"]
    lines = ["windows %d; caller FDEs %d (inside the set %d, outside %d, %d bytes)" % (
        doc["windows"], len(doc["callers"]), len(doc["callers"]) - len(out), len(out), sum(s["size"] for s in out)),
        "edges %d (%s)" % (sum(len(s["edges"]) for s in doc["callers"]),
                           dict(collections.Counter(e[1] for s in doc["callers"] for e in s["edges"]))),
        "got slots holding a window start %d; other RELATIVE words holding a window start %d" % (
            len(doc["got_slots"]), sum(len(v) for v in doc["data_references"].values()))]
    for k in sorted(c, key=str):
        lines.append("outside caller: registry=%s in_location_partition=%s fdes=%d bytes=%d" % (k[0], k[1], c[k], b[k]))
    return lines


def binary_only(doc):
    "The census without registry status, which changes as other packets register windows."
    out = json.loads(json.dumps(doc, sort_keys=True))
    for c in out["callers"]:
        c.pop("registered_component")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    doc = census()
    path = HERE / "census.json"
    if args.write:
        path.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    for line in summary(doc):
        print(line)
    if binary_only(json.loads(path.read_text())) != binary_only(doc):
        raise SystemExit("census differs from census.json")
    print("census.json reproduced (binary-derived fields)")


if __name__ == "__main__":
    main()
