"""Static #115 consensus vote comparison. All vote contents are opaque."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

START = 0x28b1ab0
HISTORY = 0x234ab40
PEER = 0x2376960
DIGEST = ROOT / "research/work-items/RE-001-i3914-digest-vote-pair-115"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return sha256(data).hexdigest()


def disasm(body):
    code = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(body, 0))
    require(code[-1].address + code[-1].size == len(body), "decode")
    return code


def destination(raw, va, off):
    return va + off + 4 + int.from_bytes(raw[off:off+4], "little", signed=True)


def calls(native, body, fields):
    a, b = disasm(native), disasm(body)
    require(len(native) == 5216 and len(a) == 1062 and len(body) == 5250, "extent")
    left, right = ([i for i in ops if i.mnemonic == "call"] for ops in (a, b))
    refs = {r[0]: r for r in fields if r[1] in (4, 9)}
    require(len(left) == len(right) == len(refs) == 39, "call count")
    edges = {}
    for i, j in zip(left, right, strict=True):
        off = j.address + j.size - 4
        require(off in refs, "call offset")
        _, kind, add, symbol = refs[off]
        opcode = b"\xe8" if kind == 4 else b"\xff\x15"
        require(i.bytes[:-4] == j.bytes[:-4] == opcode and add == -4 and
                j.bytes[-4:] == bytes(4), "call operand")
        dst = destination(native, START, i.address + i.size - 4)
        edges[i.address] = dict(source=j.address, destination=dst, symbol=symbol)
    for pc, token, dst in ((0x5f0, "11search_tree", 0x1d655e0), (0x60d, "16binary_search_by", 0x24cce40),
                           (0x765, "4Itery", 0x2385d50), (0xe09, "6quorum", 0x28aa050),
                           (0x1340, "4Take", HISTORY)):
        require(edges[pc]["destination"] == dst and token in edges[pc]["symbol"], "role")
    for first, second in ((0x5f0, 0xd7e), (0x60d, 0xd90), (0xe09, 0xebe), (0xe4f, 0xe96)):
        for k in ("symbol", "destination"):
            require(edges[first][k] == edges[second][k], "repeated role")
    return edges


def search(helper, start, count, slot):
    body = bytes.fromhex(helper["body"])
    code = disasm(body)
    calls = [i for i in code if i.mnemonic == "call"]
    if count == 1:
        require([i.op_str for i in calls] == ["rbx"], "tree comparator")
        pcs = [i.address+3 for i in code if i.bytes[:3] == b"\x48\x8b\x1d"]
        require(len(pcs) == 1 and pcs[0] < calls[0].address, "comparator load")
        prefix = b"\x48\x8b\x1d"
    else:
        pcs = [i.address+2 for i in calls]
        prefix = b"\xff\x15"
    require(len(pcs) == count and helper["fields"] == [[off, 9, -4, "memcmp"] for off in pcs],
            "memcmp relocations")
    placed = bytearray(body)
    for off in pcs:
        require(body[off-len(prefix):off+4] == prefix + bytes(4), "search operand")
        placed[off:off+4] = (slot - start - off - 4).to_bytes(4, "little", signed=True)
    return body, bytes(placed)


def collector(iterator):
    source = ROOT / "research/work-items/RE-002-node115-dep-recovery-map-writers"
    record = json.loads((source / "records.json").read_bytes())["models"][5]
    at = record["source_offset"]
    raw = (source / "bodies.bin").read_bytes()[at:at+834]
    peer = (DIGEST / "history.bin").read_bytes()
    require(len(peer) == len(raw) == 834 and sha(raw) == record["body_sha256"], "collector input")
    offsets = [f["offset"] for f in record["fields"]]
    require(offsets == [101, 295, 304, 564, 712, 792, 822, 830], "collector fields")
    placed = bytearray(raw)
    for field in record["fields"]:
        off = field["offset"]
        require(raw[off:off+4] == bytes(4) and field["addend"] == -4, "collector operand")
        if off in (101, 564):
            require("tree_next" in field["symbol"], "iterator")
            dst = iterator
        else:
            require(raw[off-2:off] == peer[off-2:off], "peer site")
            dst = destination(peer, PEER, off)
        placed[off:off+4] = (dst - HISTORY - off - 4).to_bytes(4, "little", signed=True)
    return raw, bytes(placed)


def report(target, body, fields, helpers, control):
    native = target.body(START, target.fdes[START]["end"] - START)
    edges = calls(native, body, fields)
    slot = runpy.run_path(str(DIGEST / "verify.py"))["import_slot"](target)
    output, rows = bytearray(), []
    for pc, count in ((0x5f0, 1), (0x60d, 5), (0x1340, 0)):
        addr = edges[pc]["destination"]
        if count:
            name = edges[pc]["symbol"].removeprefix(".text.")
            raw, data = search(helpers[name], addr, count, slot)
        else:
            raw, data = collector(edges[0x765]["destination"])
        require(target.fdes[addr]["end"] == addr+len(data) and target.body(addr, len(data)) == data,
                "placed helper " + hex(addr))
        rows.append(dict(start=addr, offset=len(output), length=len(data), before=sha(raw),
                         after=sha(data), gain=sum(x != y for x, y in zip(raw, data, strict=True))))
        output.extend(data)
    return dict(target_sha256=uc.SHA256, target_body_sha256=sha(native), source_sha256=sha(body),
                instructions=len(disasm(body)), fields=fields, control=control, memcmp=slot,
                calls=[dict(target=pc, **edge) for pc, edge in edges.items()], records=rows), bytes(output)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()
    saved = json.loads((HERE / "records.json").read_bytes())
    helpers = json.loads((HERE / "helpers.json").read_bytes())
    body = (HERE / "insert.bin").read_bytes()
    if args.rebuild:
        import build
        raw, fields, rebuilt, baseline = build.rebuild(ROOT)
        require(raw == body and rebuilt == helpers, "compiler outputs")
        control = dict(size=len(baseline), sha256=sha(baseline))
    else:
        fields, control = saved["fields"], saved["control"]
    data, placed = report(uc.load_target(), body, fields, helpers, control)
    require(data == saved and placed == (HERE / "placed.bin").read_bytes(), "evidence")
    print("39 calls compared, three helpers placed, caller extent mismatch")


if __name__ == "__main__":
    main()
