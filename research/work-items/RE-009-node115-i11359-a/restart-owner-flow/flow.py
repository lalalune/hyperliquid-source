# SPDX-License-Identifier: MIT
"""Static owner provenance across normal and exceptional edges."""
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_AC_WRITE
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP, X86_REG_RBP, X86_REG_RSP

sys.path.insert(0, "tools")
from unwind_compare_115 import Image

node = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
owners = (0x18802e0, 0x4854da0)
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True


def graph(a, body, frame):
    ins = {i.address-a: i for i in cs.disasm(body, a)}
    assert sum(i.size for i in ins.values()) == frame["range"] == 3451
    edges = defaultdict(list)
    exits = {}
    for p, i in ins.items():
        n = p+i.size
        if i.mnemonic == "ret":
            exits[p] = "return"
        elif i.mnemonic.startswith("j"):
            op = i.operands[0]
            if op.type == X86_OP_IMM:
                edges[p].append((op.imm-a, "jump"))
                if i.mnemonic != "jmp":
                    edges[p].append((n, "next"))
            else:
                assert i.mnemonic == "jmp" and op.type == X86_OP_MEM
                assert op.mem.base == X86_REG_RIP and not op.mem.index
                assert a+n+op.mem.disp == 0x64df4a0
                exits[p] = "release"
        elif i.mnemonic == "call":
            op = i.operands[0]
            if op.type == X86_OP_IMM and op.imm == 0x63f0a50:
                exits[p] = "resume"
            elif p == 3445:
                assert op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP
                assert a+n+op.mem.disp == 0x64df4c0
                exits[p] = "panic"
            else:
                edges[p].append((n, "next"))
                for start, length, pad, _ in frame["sites"]:
                    if start <= n-1 < start+length and pad:
                        edges[p].append((pad, "pad"))
        else:
            edges[p].append((n, "next"))
    assert exits == {2360:"release", 2380:"return", 2596:"resume", 3440:"resume", 3445:"panic"}, exits
    return ins, edges, exits


def flow(a, body, frame, verbose):
    ins, edges, exits = graph(a, body, frame)
    # State identifies the last established owner definition, or -1 for unknown.
    pending = [(0, -1, False, 0, False)]
    states = defaultdict(set)
    fields = {}
    writes = set()
    while pending:
        p, owner, saved, sp, cleanup = pending.pop()
        state = owner, saved, sp, cleanup
        if state in states[p]:
            continue
        states[p].add(state)
        i = ins[p]
        regs = {i.reg_name(r) for r in i.regs_access()[1]}
        for op in i.operands:
            if op.type != X86_OP_MEM or i.mnemonic == "nop":
                continue
            m = op.mem
            if X86_REG_RBP in (m.base, m.index):
                assert owner >= 0, ("lost owner", p)
                fields[p] = m.disp
            if m.base == X86_REG_RSP and op.access & CS_AC_WRITE:
                assert not m.index and sp == -168
                if m.disp < 120 and m.disp+op.size > 112:
                    assert i.mnemonic == "mov" and i.op_str == "qword ptr [rsp + 0x70], rbp"
                    saved = owner >= 0
                    writes.add(p)
        if regs & {"rsp", "esp", "sp", "spl"}:
            if i.mnemonic in ("push", "pop"):
                sp += 8 if i.mnemonic == "pop" else -8
            elif i.mnemonic not in ("call", "ret"):
                assert i.mnemonic in ("sub", "add") and i.op_str == "rsp, 0x78"
                sp += 120 if i.mnemonic == "add" else -120
        if i.mnemonic == "call":
            assert sp == -168
        if regs & {"rbp", "ebp", "bp", "bpl"}:
            writes.add(p)
            owner = -1
            if i.mnemonic == "mov" and p == 14 and i.op_str == "rbp, rdi":
                assert all(x.mnemonic in ("push", "sub") for k,x in ins.items() if k < p)
                owner = p
            if i.mnemonic == "mov" and i.op_str == "rbp, qword ptr [rsp + 0x70]":
                assert saved and sp == -168, ("missing spill", p)
                owner = p
        if p in exits:
            assert sp == (0 if exits[p] in ("return", "release") else -168)
        for dest, kind in edges[p]:
            pending.append((dest, owner, saved, sp, cleanup or kind == "pad"))
    assert set(exits) <= states.keys()
    assert all(i.mnemonic == "nop" for p,i in ins.items() if p not in states)
    assert [fields[p] for p in (2278,2290,3418,3425)] == [0x2758,0x2760]*2
    if verbose:
        print(hex(a), hex(frame["fde"]), hex(frame["lsda_va"]), sha256(body).hexdigest())
        print("reachable/decoded", len(states), len(ins), "field-sites", len(fields))
        for p in sorted(states):
            i = ins[p]
            if p in fields or p in writes or p in exits or len(edges[p]) != 1 or i.mnemonic == "jmp":
                print(p, i.bytes.hex(), i.mnemonic, i.op_str, exits.get(p, edges[p]),
                      "incoming-def", sorted({s[0] for s in states[p]}))
    return dict(edges), fields, dict(states)


def main():
    raw = node.read_bytes()
    assert sha256(raw).hexdigest() == digest
    print("RE-009 #115", digest)
    image = Image(raw)
    results = []
    for a in owners:
        frame = image.frame(a)
        body = raw[a-4096:a-4096+3451]
        results.append(flow(a, body, frame, True))
        for pos, old, new in [(16,0xfd,0xf5), (404,112,104), (580,112,104),
                              (2137,112,104), (2362,body[2362],body[2362]^1)]:
            bad = bytearray(body)
            assert bad[pos] == old
            bad[pos] = new
            try:
                flow(a, bytes(bad), frame, False)
            except AssertionError as error:
                print("rejected", pos, old, new, str(error) or "binding")
            else:
                raise AssertionError(pos)
    assert results[0] == results[1]
    print("paired graphs, fields and reaching definitions equal")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    main()
