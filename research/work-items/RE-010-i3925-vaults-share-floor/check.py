"""RE-010 #3925. Strict share floor inside the complete linked update."""
import difflib
import io
import json
import re
from pathlib import Path
import struct
import sys

BASE = Path("research/work-items/RE-010-i3925-vaults-deposit-snapshot")
sys.path.insert(0, str(BASE))
from caller import (DIS, ELFFile, GOT, Image, ROOT, body, c, decode, destination, digest,
                    inspect, pc_rela, reject, relocs, require, size, v)

# Relative to the two parent FDEs. End just before the tree exhaustion handler.
N, P, LENGTH = 0x540, 0x530, 410
LITERALS = {0x4599a0: 1e6, 0x459010: float("inf"), 0x459ba0: 1e-15, 0x459920: 1e-7}
STACK = [(0x651 + 5, 0x70, 0x68), (0x66e + 4, 8, 0x70)]


# Values the host's C runtime objects move in the probe image. Lengths stay compared.
PLACED = {"fde", "cie", "start", "end", "lsda", "frame", "common", "site", "destination", "landing",
          "slot", "personality", "probe_va", "probe_slot", "probe_body"}


def unplaced(value, name="", probe=False):
    if isinstance(value, dict):
        return {k: unplaced(x, k, probe or k == "probe") for k, x in value.items()}
    if isinstance(value, list):
        return [unplaced(x, name, probe) for x in value]
    if name.startswith("probe") or probe and name in PLACED:
        return len(value) if isinstance(value, str) else None
    return value


def refs(image, start):
    raw = body(image, start)
    return [(i.address + i.size - 4 - start, i.mnemonic) for i in DIS.disasm(raw, start)
            if i.mnemonic == "call" or "rip" in i.op_str]


def check_stack(raw, probe):
    div, map_slot = ("0x68", "0x70") if probe else ("0x70", "8")
    ops = {i.address: i.mnemonic+" "+i.op_str for i in DIS.disasm(raw, 0)}
    writes = {
        (0x31a, 0x34b): f"movsd qword ptr [rsp + {div}], xmm0",
        (0x4aa, 0x4b8): "lea r9, [r15 + 0x50]",
        (0x4ae, 0x4bc): f"mov qword ptr [rsp + {map_slot}], r9",
        (0x4da, 0x4e8): f"movsd xmm1, qword ptr [rsp + {div}]",
        (0x641, 0x651): f"divsd xmm0, qword ptr [rsp + {div}]",
        (0x65e, 0x66e): f"mov rsi, qword ptr [rsp + {map_slot}]",
    }
    for offsets, expected in writes.items():
        require(ops.get(offsets[0 if probe else 1]) == expected, "stack use")
    return [offsets[0 if probe else 1] for offsets in writes]


def loop(x, y, fields):
    require(len(x) == len(y) == LENGTH, "loop extent")
    link = set()
    require(len(fields) == 5, "loop references")
    for f in fields:
        i = f["node_offset"] - N
        require(i == f["offset"] - P and f["type"] in (2, 4), "loop field")
        for data, start, key in [(x, ROOT+N, "target_va"), (y, f["base"]+P, "probe_va")]:
            require(destination(data, start, i) == f[key], "link drift")
        link.update(range(i, i+4))
    diff = [(i+N, u, w) for i, (u, w) in enumerate(zip(x, y)) if i not in link and u != w]
    require(diff == STACK, "loop opcode, branch, or spill drift")
    return dict(length=LENGTH, raw_equal=sum(u == w for u, w in zip(x, y)),
                non_relocation=LENGTH-len(link), residuals=diff)


def locate(data):
    im = Image(data, False)
    start, = [k for k, (name, n) in im.symbols.items() if name.endswith("11add_deposit")]
    require(im.symbols[start][1] == size(im, start) == 2357, "probe extent")
    return im, start


def compare(node, old, data, control):
    probe, a = locate(data)
    other, b = locate(control)
    require(a == b, "control VA")
    x, y, z = body(node, ROOT), body(probe, a), body(other, b)
    ns, _ = decode(node, ROOT)
    ps, _ = decode(probe, a)
    blocks = difflib.SequenceMatcher(None, ns, ps, autojunk=False).get_matching_blocks()
    require((len(ns), len(ps), sum(t.size for t in blocks)) == (543, 539, 480), "alignment")
    delta = [(i, j, k) for i, (j, k) in enumerate(zip(y, z)) if j != k]
    require(delta == [(0x619, 0x77, 0x73)] and x[0x629:0x62b] == y[0x619:0x61b] == b"\x77\x40",
            "floor branch")
    text, syms = relocs(ELFFile(io.BytesIO(data)), "text")
    calls = {f["node_offset"]: f for f in old["calls"]}
    links, rows = {}, []
    for (n, op), (p, ins) in zip(refs(node, ROOT), refs(probe, a), strict=True):
        t, r = destination(x, ROOT, n), destination(y, a, p)
        typ, add, idx = text[a+p]
        sym = syms.get_symbol(idx).name
        require(op == ins and links.setdefault(t, r) == r, "reference order")
        row = dict(node_offset=n, offset=p, target_va=t, probe_va=r, base=a,
                   type=typ, addend=add, symbol=sym)
        if op == "call":
            prior = calls[n]
            require((prior["target_va"], prior["type"]) == (t, typ), "call kind")
            if t in GOT:
                require(typ == 9 and add == -4 and sym == prior["symbol"]
                        and v.meaning(data, probe.sections, probe.dynamic, probe.symbols, 41, r) == re.sub(r"17h[0-9a-f]{16}E$", "", sym),
                        "GOT binding")
            elif t == c.RESUME:
                require((typ, add, sym) == (4, -4, "_Unwind_Resume"), "unwind")
                row["slot"] = c.resume(ELFFile(io.BytesIO(data)), probe.read, r)
            else:
                pc_rela(text, syms, a+p, r-a-p-4, 4)
                name, length = probe.symbols[r]
                require(name == prior["callee"] and size(probe, r) == length == prior["probe_extent"],
                        "callee changed")
                row.update(callee=name, extent=length)
        else:
            pc_rela(text, syms, a+p, r-a-p-4, 2)
            if t in LITERALS:
                value = node.read(t, 8)
                require(value == probe.read(r, 8) == struct.pack("<d", LITERALS[t]), "literal")
                row["bytes"] = value.hex()
            else:
                require(op == "lea", "unclassified data")
                for img, dst, side in [(node, t, "node"), (probe, r, "probe")]:
                    row[side] = v.meaning(img.data, img.sections, img.dynamic, None, 2, dst)
        rows.append(row)
    require(len(rows) == 30 and {a+f["offset"] for f in rows} ==
            {k for k in text if a <= k < a+len(y)}, "reference coverage")
    frame = probe.extract(a, len(y), rows)
    require(len(frame["sites"]) == 8 and len(frame["edges"]) == 8, "exception ranges")
    for record, start in [(old["node"], N), (frame, P)]:
        begin, length, cleanup, action = record["sites"][2]
        require((begin, length, action) == (start, 380, 0), "protected span")
        guarded = [edge for edge in record["edges"]
                   if begin <= edge["site"] - record["start"] < begin + length]
        require(len(guarded) == 3 and all(edge["landing"] == record["start"] + cleanup
                                         for edge in guarded), "iterator cleanup")
    for left, right in zip(old["node"]["edges"], frame["edges"], strict=True):
        require((links[left["destination"]], left["action"]) ==
                (right["destination"], right["action"]), "unwind action")
    locations = [r for r in rows if "node" in r]
    require(len(locations) == 4 and all(r["node"] == r["probe"] and
            "btree/navigate.rs" in r["node"] for r in locations[2:]), "panic locations")
    require([r["node"] for r in locations[:2]] ==
            ["l1/src/qtys/mod.rs:834:1", "l1/src/qtys/impl_ntl.rs:70:1"], "diagnostics")
    fields = [f for f in rows if P <= f["offset"] < P+LENGTH]
    require([f["target_va"] for f in fields] ==
            [0x3905690, 0x459920, 0x459010, 0x3cd3550, 0x3f19c20], "loop targets")
    u, w = x[N:N+LENGTH], y[P:P+LENGTH]
    stats = loop(u, w, fields)
    reject(loop, u, z[P:P+LENGTH], fields)
    for i in range(LENGTH):
        bad = bytearray(w)
        bad[i] ^= 1
        reject(loop, u, bad, fields)
    for i in range(len(fields)):
        reject(loop, u, w, fields[:i]+fields[i+1:])
    reject(loop, u, w[:-1], fields)
    return dict(sha256=v.SHA, baseline=digest((BASE/"caller.json").read_bytes()),
                strict=digest(data), inclusive=digest(control), control_delta=delta,
                target=x.hex(), probe=y.hex(), frame=frame, references=rows, alignment=blocks,
                raw_equal_at_offset=sum(i == j for i, j in zip(x, y)), loop=stats,
                slots=[check_stack(x, False), check_stack(y, True)])


def main():
    first, second = map(Path, sys.argv[1:])
    binary = Path("artifacts/node/115/hl-node").read_bytes()
    require(digest(binary) == v.SHA, "wrong node")
    node = Image(binary, True)
    for name in ("baseline", "strict", "inclusive"):
        require((first/name).read_bytes() == (second/name).read_bytes(), "build drift")
    old = inspect(node, (first/"baseline").read_bytes())
    require(unplaced(json.loads(json.dumps(old))) == unplaced(json.loads((BASE/"caller.json").read_text(encoding="utf-8"))), "baseline")
    result = compare(node, old, (first/"strict").read_bytes(), (first/"inclusive").read_bytes())
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
