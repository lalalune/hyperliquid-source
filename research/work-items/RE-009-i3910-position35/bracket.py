"""Disjoint witnesses bounding the three hub descriptors, with no target Location as input."""
from bisect import bisect_right
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone as cs
import numpy as np

from mutate import BASE, DB, ROOT

B = ROOT.parent / "RE-009-i3910-marker-followup"
sys.path.insert(0, str(B))
import blind
from blind import Image, require

NODE = Path("artifacts/node/115/hl-node")
DIRS = (0x16928B0, 0x16929B0)
ONCE, NONE, RESULT, WRITE = 0x5C87D50, 0x1680C10, 0x1680C30, blind.WRITER


def digest(b):
    return sha256(b).hexdigest()


def rela(img):
    r = img.secs[".rela.dyn"]
    return struct.iter_unpack("<QQq", img.data[r["offset"]:r["offset"] + r["size"]])


def project(img):
    text, lo, extents, _, _ = blind.project(img.data)
    code = {s: a for s, k, a in rela(img) if k == 8 and a in extents}
    return text, lo, extents, code


def instructions(view, start, n=None):
    text, lo, ends, _ = view
    require(start not in blind.EXCLUDE and start in ends, "exterior FDE required")
    if n is not None:
        require(ends[start] == start + n, "wrong FDE size")
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    return list(decoder.disasm(text[start-lo:ends[start]-lo], start))


def rip(ins, mnemonic, reg=None):
    require(ins.mnemonic == mnemonic and "rip" in ins.op_str and ins.disp_size == 4 and
            (reg is None or ins.op_str.startswith(reg + ", [rip")), "wrong RIP operand")
    return ins.address + ins.size + ins.disp


def call_to(view, fde, n, callee):
    ins = instructions(view, fde, n)
    j, = [j for j, i in enumerate(ins) if i.mnemonic == "call" and "rip" in i.op_str and
          view[3].get(rip(i, "call")) == callee]
    return ins, j


def lower(view):
    # Two separate configuration users identify the two callbacks through the same table.
    users = []
    for fde in DIRS:
        ins, j = call_to(view, fde, 254, ONCE)
        t, w, stack, one = ins[j-4:j]
        require((stack.mnemonic, stack.op_str, one.mnemonic, one.op_str) ==
                ("lea", "rdx, [rsp + 0x18]", "mov", "esi, 1"), "Once call arguments")
        users.append((fde, rip(t, "lea", "rcx"), rip(w, "lea", "r8"), ins[j].address))
    (table, where), = {(t, w) for _, t, w, _ in users}
    require(where == table + 40, "configuration vtable footprint")
    methods = [view[3][table+d] for d in (24, 32)]
    require(len(set(methods)) == 2, "collapsed callback pair")
    sites = []
    for fde in methods:
        ins, j = call_to(view, fde, 102, NONE)
        sites.append((fde, rip(ins[j-1], "lea", "rdi"), ins[j].address))
    endpoint, = {ptr for _, ptr, _ in sites}
    require(endpoint == where + 24, "Once callback and caller record spacing")
    return endpoint + 24, dict(config=[[hex(x) for x in v] for v in users],
                                callbacks=[[hex(x) for x in v] for v in sites])


def upper(view):
    # Reuse marker-followup's disjoint drop / Debug method anchor, with no hub-slot inputs.
    after = 0x1692FF0 + blind.EXCLUDE[0x1692FF0]
    ins = instructions(view, after, 8)
    require([(i.mnemonic, i.op_str) for i in ins] ==
            [("mov", "rdi, qword ptr [rdi]"), ("mov", "rax, qword ptr [rdi]"),
             ("jmp", "qword ptr [rax]")], "drop thunk")
    table, = [s for s, a in view[3].items() if a == after and view[3].get(s+24) == blind.DEBUG]
    return table


def markers(view):
    text, lo, ends, code = view
    slot, = [s for s, a in code.items() if a == WRITE]
    calls = blind.writer_sites(text, lo, ends, slot)
    value, = {int(s["third"], 16) for s in calls if s["drops_error"]}
    require(all((int(s["third"], 16) == value) == s["drops_error"] for s in calls),
            "marker and non-marker conflated")
    return value


def order(source):
    # The natural link supplies descriptor order and offsets. Drop all line and column values.
    hub, shared = [], []
    for name, fn in source["callers"].items():
        a = blind.NAMES[name]
        require(blind.EXCLUDE[a] == fn["size"], "profile size")
        for field in fn["fields"]:
            path, offs = field["location"][0], field["offset"]
            require(path in (DB, BASE), "different source file")
            (hub if path == DB else shared).append((int(field["address"], 16), a, offs))
    hub.sort()
    require([v-hub[0][0] for v, _, _ in hub] == [0, 24, 48] and
            len(shared) == 2 and shared[0][0] == shared[1][0], "linked descriptor pattern")
    return [t[1:] for t in hub], [t[1:] for t in shared]


def placement(view, source):
    start, proof = lower(view)
    end = upper(view)
    hub, shared = order(source)
    marker = markers(view)
    require(end - start == len(hub)*24, "no room or surplus bytes between anchors")
    prediction = {k: start + 24*i for i, k in enumerate(hub)}
    prediction.update({k: marker for k in shared})
    proof.update(interval=[hex(start), hex(end)], marker=hex(marker),
                 predicted={f"{a:#x}+{p:#x}": hex(v) for (a, p), v in prediction.items()})
    return prediction, proof


def path_view(img):
    # Separate test. Use only the source path and RELATIVE rows, without descriptor bytes.
    paths = {}
    rd = img.secs[".rodata"]
    data = img.data[rd["offset"]:rd["offset"] + rd["size"]]
    for filename in (BASE, DB):
        q = filename.encode()
        require(data.count(q) == 1, "path occurrence")
        paths[rd["address"] + data.index(q)] = filename
    return {s: paths[a] for s, k, a in rela(img) if k == 8 and a in paths}


def exterior(view, paths):
    """Inspect all possible signed RIP displacements with up to 8 trailing bytes."""
    text, lo, ends, code = view
    sites = defaultdict(list)
    rejected = []
    starts = sorted(ends)
    # Unsigned subtraction here keeps a potential positive trailing distance.
    # Decode every numerical match from its exterior FDE before counting it.
    for r in range(4):
        words = np.frombuffer(text, dtype="<u4", offset=r, count=(len(text)-r)//4).copy()
        words += np.arange(lo+r+4, lo+r+4+4*len(words), 4, dtype="<u4")
        for ptr in paths:
            for h in np.flatnonzero((ptr - words) <= 8):
                pc = lo + r + 4*int(h)
                a = starts[bisect_right(starts, pc)-1]
                valid = False
                if a <= pc < ends[a] and a not in blind.EXCLUDE:
                    ins = instructions(view, a)
                    for j, i in enumerate(ins):
                        if i.disp_size == 4 and i.address + i.disp_offset == pc and \
                                "rip" in i.op_str and rip(i, "lea") == ptr:
                            call = next(x for x in ins[j+1:j+12] if x.mnemonic == "call")
                            dst = code[rip(call, "call")] if "rip" in call.op_str else int(call.op_str, 0)
                            sites[ptr].append([hex(a), hex(pc), i.op_str.split(",")[0], hex(dst)])
                            valid = True
                if not valid:
                    require(a <= pc < ends[a] and a not in blind.EXCLUDE, "off-FDE coincidence")
                    hit, = [i for i in ins if i.address <= pc < i.address+i.size]
                    trailing = ptr - (pc + 4 + struct.unpack_from("<i", text, pc-lo)[0])
                    rejected.append([hex(ptr), hex(pc), trailing, hex(a), hex(hit.address),
                                     hit.bytes.hex(), hit.mnemonic, hit.op_str])
    return dict(sites), sorted(rejected)


def complement(paths, users):
    hub = sorted(p for p, name in paths.items() if name == DB and p not in users)
    require(len(hub) == 3, "ambiguous hub by elimination")
    marker, = [p for p, name in paths.items() if name == BASE and
               len({u[0] for u in users.get(p, ())}) > 1 and
               all(x[2:] == ["rdx", hex(WRITE)] for x in users[p])]
    return hub, marker
