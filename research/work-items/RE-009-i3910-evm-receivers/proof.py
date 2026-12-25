"""Static witnesses shared by the reader and its Bytes consumers."""
from pathlib import Path
import json
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
WORK = Path("research/work-items")
FP = WORK / "RE-009-i3910-indirect-fp"
BYTES = WORK / "RE-002-node115-bytes-block-link"
JEM = WORK / "RE-002-node115-jemalloc-source-link"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path[:0] = [str(Path("tools").resolve()), str(FP.resolve())]
from flow import Binary, Flow, detail, require, sha, via_rip
from bindings import direct, verify_ops
import methods

DEC, JOURNAL, ENCODE = 0x3916520, 0x38DC850, 0x3916360
READER, NUM, ARRAY, RAW, HEX, HEX_VEC = 0x31A0A10, 0x3435D00, 0x3EFAAB0, 0x3EFA220, 0x3EFAEB0, 0x167AFD0
STATIC, SHARED, ODD, EVEN, MUT, EMPTY = 0x6403FC0, 0x6404008, 0x64040C0, 0x64040E8, 0x6404170, 0x648C7D0
MALLOC, FREE = 0x6355830, 0x635DE30
SWITCHES = ((0x6C7A0C, 225), (0x6C7D90, 18), (0x77ED70, 33))


def read_binary():
    b = Binary(json.loads((FP / "inputs.json").read_text()))
    b.visited = set()
    decode = b.decode

    def record(a):
        b.visited.add(a)
        return decode(a)

    b.decode = record
    for base, count in SWITCHES:
        b.tables.append(dict(address=base, size=4 * count, id=f"reader-{base:x}"))
    return b


def flow(b, a):
    g = Flow(b, a)
    require(all(i.operands[0].imm in g.ins if i.operands[0].type == cs.CS_OP_IMM
                else i.address in g.tables for i in g.code if i.group(cs.CS_GRP_JUMP)),
            f"{a:#x} unaccounted branch or tail")
    return g


def origins(g, off, reg, expected=None):
    actual = g.definitions(g.start + off, reg)[0]
    if expected is None:
        expected = [(0, "rdi")]
    observed = [(a - g.start if a else 0, r) for a, r in actual]
    require(observed == expected, f"{g.start + off:#x} {reg} definitions {observed}")
    return [detail(g.ins[a]) if a else dict(entry=r) for a, r in actual]


def guards(g, cuts):
    """Each edge on the left must be taken to reach every site on its right."""
    a = g.start
    rows = []
    for (src, dst), users in cuts.items():
        edge = (a + src, a + dst)
        require(edge[1] in g.succ[edge[0]], "missing guard edge")
        left = methods.reachable_except(g, {edge})
        require(all(a + u in g.live and a + u not in left for u in users),
                f"{a + src:#x} bypassed guard")
        rows.append(dict(edge=list(map(hex, edge)), dominates=[hex(a + u) for u in users]))
    return rows


def exits(g, gates, returns, skip=(), tails=()):
    """Track the last result certificate on every structural path, including LSDA edges."""
    a = g.start
    skip = {(a + x, a + y) for x, y in skip}
    require(all(v in g.succ[u] for u, v in skip), "missing contradictory edge")
    work, seen, found = [(a, None)], set(), {}
    while work:
        pc, gate = work.pop()
        if (pc, gate) in seen:
            continue
        seen.add((pc, gate))
        off = pc - a
        if off in gates:
            gate = off
        if g.ins[pc].mnemonic == "ret" or off in tails:
            require(gate is not None, f"{pc:#x} uncovered result")
            found.setdefault(off, set()).add(gate)
        work.extend((dst, gate) for dst in g.succ[pc] if (pc, dst) not in skip)
    require(set(found) == set(returns) | set(tails) and set().union(*found.values()) == set(gates),
            f"{a:#x} result frontier")
    return {hex(a + off): {hex(a + j): gates[j] for j in sorted(tags)}
            for off, tags in sorted(found.items())}


def straight(g, start, stop):
    # Check every interior point has exactly the previous decoded predecessor.
    a = g.start
    i, j = g.ix[a + start], g.ix[a + stop]
    require(i <= j and all(g.pred[v.address] == {u.address}
                           for u, v in zip(g.code[i:j], g.code[i+1:j+1])),
            f"{a + start:#x} non-linear transfer")


def table_ref(g, off, reg, target):
    i = g.ins[g.start + off]
    address = via_rip(i)
    require(i.mnemonic in ("lea", "mov") and i.op_str.split(",")[0] == reg
            and address is not None, "RIP-relative table load")
    if i.mnemonic == "mov":
        require(g.binary.rela[address] == (8, target), "table GOT pointer")
    else:
        require(address == target, "table address")
    return dict(load=detail(i), address=hex(address), table=hex(target))


def by_address(g, off):
    return g.ins[g.start + off]


def hexes(values):
    return list(map(hex, sorted(values)))
