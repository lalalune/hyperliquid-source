"""Replay prefix comparisons, then follow Msg tag 2 through every normal return."""
import runpy
from pathlib import Path

import capstone

base = runpy.run_path(str(Path(__file__).resolve().parents[1] / "msg-dispatch/check.py"))
md, dump, caller = (base[k] for k in ("md","dump","caller"))
entry = base["destinations"][2]
start = 0x2b6aea0
code = {i.address:i for i in md.disasm(caller,start)}
assert sum(i.size for i in code.values()) == len(caller)


def paths(body, pc, roles):
    pending = [(pc, (), set())]
    outcomes = []
    visited = set()
    while pending:
        pc, events, seen = pending.pop()
        assert pc not in seen
        seen = seen | {pc}
        visited.add(pc)
        i = body[pc]
        if i.mnemonic == "ret":
            outcomes.append(events)
            continue
        if i.mnemonic == "call":
            events += (roles[pc],)
        if i.group(capstone.CS_GRP_JUMP):
            assert i.operands[0].type == capstone.CS_OP_IMM
            pending.append((i.operands[0].imm, events, seen))
            if i.mnemonic == "jmp":
                continue
        pending.append((pc+i.size, events, seen))
    for addr in sorted(visited):
        dump(addr,body[addr].bytes)
    print("visited", len(visited), "paths", sorted(outcomes))
    return sorted(outcomes)


def check(body):
    for site,op,dest in [(0x2b6b10c,"call",0x2cd7830),(0x2b6b12a,"je",0x2b6b19f),
                         (0x2b6b16a,"call",0x2cdc130),(0x2b6b190,"jne",0x2b6b68b),
                         (0x2b6b847,"jmp",0x2b6b8d7),(0x2b6bab4,"jmp",0x2b6b058)]:
        i = body[site]
        assert i.mnemonic == op and i.operands[0].imm == dest
    for site in (0x2b6b109,0x2b6b167):
        assert body[site].mnemonic == "mov" and body[site].op_str == "rsi, r14"


check(code)
for site in (0x2b6b10c,0x2b6b12a,0x2b6b16a,0x2b6b190,0x2b6b847,0x2b6bab4):
    altered = code[site].bytes.copy()
    if len(altered) >= 5:
        altered[-4] ^= 1
    else:
        altered[1] ^= 1
    try:
        check({**code,site:next(md.disasm(altered,site))})
    except AssertionError:
        print(hex(site),"displacement corruption rejected")
    else:
        raise AssertionError(site)
assert paths(code,entry,{0x2b6b10c:"tail",0x2b6b16a:"header"}) == [
    ("tail",), ("tail","header"), ("tail","header")]
section = base["compiled"]("decode_msg_step")
obj = {i.address:i for i in md.disasm(section.data(),0)}
names = {base["symbol"](key).name:role for key,role in [
    ("decode_msg_prefix","prefix"),("decode_row_tail","tail"),("decode_header_2cdc130","header")]}
names["memcpy"] = "copy"
roles = {}
for offset,kind,s,add in base["fields"](section):
    assert kind == 9 and add == -4
    pc = offset-2
    assert obj[pc].mnemonic == "call" and obj[pc].size == 6
    roles[pc] = names[s.name]
    print(hex(pc),s.name)
assert obj[0x4a].op_str == "eax, 2"
assert paths(obj,0,roles) == [("prefix",)]*2 + [
    ("prefix","tail"), ("prefix","tail","header"), ("prefix","tail","header","copy")]
