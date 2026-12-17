#!/usr/bin/env python3
"""RE-008 #3928: who can read or persist the slow ABCI engine while node #115 waits to exit after a writer panic.

Static only. The ELF is read and authenticated; every fact below is re-derived from its bytes, relocations, FDEs and
LSDA call-site tables. The binary is never executed. The Image, reference census, LSDA classifier and Location reader
come from the landed packet RE-008-node115-link-staking-second-write-exits/verify.py (imported, not copied). The
second gossip read's snapshot route was first mapped by RE-017-state-snapshot-handoff-115; snapshot_read() re-derives
the part of it this packet relies on.

    python3 research/work-items/RE-008-node115-panic-window-readers/verify.py            # check against records.json
    python3 research/work-items/RE-008-node115-panic-window-readers/verify.py --write    # rewrite records.json
"""

import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = ROOT / "research/work-items/RE-008-node115-link-staking-second-write-exits/verify.py"
spec = importlib.util.spec_from_file_location("link_staking_exits", SOURCE)
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)
from capstone.x86 import X86_OP_MEM, X86_REG_RIP, X86_REG_RSP  # noqa: E402

RECORDS = HERE / "records.json"
ELF = ROOT / "artifacts/node/115/hl-node"
WRITER = 0x4fcac10

# (va, mnemonic, operands) as Capstone prints them.
WRITER_WITNESS = [
    (0x4fcac75, "lea", "rax, [r15 + 0x6a8]"),
    (0x4fcac7c, "mov", "qword ptr [rsp + 0x10], rax"),
    (0x4fcac81, "mov", "ecx, 8"),
    (0x4fcac86, "xor", "eax, eax"),
    (0x4fcac88, "lock cmpxchg", "qword ptr [r15 + 0x6a8], rcx"),
    (0x4fcad29, "lea", "rax, [r15 + 0x6a8]"),
    (0x4fcad30, "mov", "qword ptr [rsp + 0x10], rax"),
    (0x4fcad35, "mov", "ecx, 8"),
    (0x4fcad3a, "xor", "eax, eax"),
    (0x4fcad3c, "lock cmpxchg", "qword ptr [r15 + 0x6a8], rcx"),
    (0x4fcae24, "lea", "rcx, [r15 + 0x6b0]"),
    (0x4fcae48, "call", "0x59ec200"),
    # landing pad of the row that covers the call above
    (0x4fcb086, "mov", "rbx, rax"),
    (0x4fcb089, "xor", "ecx, ecx"),
    (0x4fcb08b, "mov", "eax, 8"),
    (0x4fcb090, "mov", "rdx, qword ptr [rsp + 0x10]"),
    (0x4fcb095, "lock cmpxchg", "qword ptr [rdx], rcx"),
    (0x4fcb09a, "je", "0x4fcb105"),
    (0x4fcb09c, "mov", "rdi, qword ptr [rsp + 0x10]"),
    (0x4fcb0a1, "xor", "esi, esi"),
    (0x4fcb0a3, "call", "qword ptr [rip + 0x1515f57]"),
    (0x4fcb0a9, "jmp", "0x4fcb105"),
    (0x4fcb105, "mov", "rdi, rbx"),
    (0x4fcb108, "call", "0x63f0a50"),
]
# Shared acquire and the six-field read in the save-thread reader 0x4fc4770; the gossip readers' engine loads.
READER_WITNESS = [
    (0x4fc47cc, "lea", "r15, [r14 + 0x6a8]"),
    (0x4fc47d3, "mov", "rax, qword ptr [r14 + 0x6a8]"),
    (0x4fc47da, "mov", "ecx, eax"),
    (0x4fc47dc, "and", "ecx, 8"),
    (0x4fc47df, "shr", "ecx, 3"),
    (0x4fc47e2, "cmp", "rax, -0x10"),
    (0x4fc47e6, "setae", "dl"),
    (0x4fc47e9, "or", "dl, cl"),
    (0x4fc47eb, "je", "0x4fc47ff"),
    (0x4fc47f7, "call", "qword ptr [rip + 0x151c7db]"),
    (0x4fc47ff, "lea", "rcx, [rax + 0x10]"),
    (0x4fc4803, "lock cmpxchg", "qword ptr [r15], rcx"),
    (0x4fc48aa, "mov", "rax, qword ptr [r14 + 0xb00]"),
    (0x4fc48b1, "movups", "xmm0, xmmword ptr [rax + 0x10]"),
    (0x4fc48bd, "mov", "r15, qword ptr [rax + 0x28]"),
    (0x4fc48c1, "movupd", "xmm0, xmmword ptr [rax + 0x10e8]"),
    (0x4fc48d2, "mov", "ecx, dword ptr [rax + 0x68]"),
    (0x4fc48d9, "mov", "rax, qword ptr [rax + 0x60]"),
    (0x4fc01b5, "lea", "r14, [r15 + 0x6a8]"),
    (0x4fc01e8, "lea", "rcx, [rax + 0x10]"),
    (0x4fc01ec, "lock cmpxchg", "qword ptr [r14], rcx"),
    (0x4fc02b3, "mov", "rax, qword ptr [r15 + 0xb00]"),
    (0x4fc02ba, "mov", "rcx, qword ptr [rax + 0x10]"),
    (0x4fc02c6, "movupd", "xmm0, xmmword ptr [rax + 0x18]"),
    (0x4fc2439, "lea", "rdx, [rbx + 0x6b0]"),
    (0x4fc2450, "call", "0x59ebeb0"),
]
SAVE_LOOP_WITNESS = [
    (0x5a396c4, "call", "0x5648400"),
    (0x5a396d3, "call", "0x5942870"),
    (0x5a396ef, "call", "0x50de010"),
    (0x5a3971b, "call", "0x4e3fe00"),
    (0x5a39720, "mov", "r14d, 5"),
    (0x5a39740, "je", "0x5a396b0"),
    (0x5a3976a, "call", "rbp"),
]
SLOTS = {  # slot -> expected relocation
    0x64e1000: ("RELATIVE", 0x5bb35f0),
    0x64e0ff0: ("RELATIVE", 0x5bb2440),
    0x64e0fd8: ("RELATIVE", 0x5bb1a60),
    0x64e11e8: ("GLOB_DAT", "clock_nanosleep"),
    0x64e1750: ("RELATIVE", 0x15d63c0),
    0x64ee178: ("JUMP_SLOT", "_Unwind_Resume"),
    0x64df508: ("GLOB_DAT", "memcpy"),
}
# Second gossip read 0x4fc2330 -> 0x59ebeb0 (route first mapped by RE-017-state-snapshot-handoff-115, re-derived here).
# 0x59ebeb0 either builds the snapshot inline or schedules a job whose callback 0x5669160 runs builder 0x5444fa0. Both
# forms read state = [ctx + 0x450] with ctx = runner + 0x6b0, i.e. the record pointer at runner + 0xb00, run the state
# encoder through 0x4e48ee0 -> 0x4e36140 -> 0x4e4b860 -> 0x5480950, read state +0x28 and copy three 0x810-byte ranges.
SNAPSHOT_WITNESS = [
    (0x4fc255d, "lea", "rdx, [rbx + 0x6b0]"),
    (0x4fc2577, "call", "0x59ebeb0"),
    (0x59ebed0, "mov", "r14, rdx"),
    (0x59ebee0, "mov", "rdx, qword ptr fs:[rax]"),
    (0x59ebef8, "cmp", "rax, rcx"),
    (0x59ebefb, "jne", "0x59ec101"),
    (0x59ebf01, "lea", "rbx, [r14 + 0x450]"),
    (0x59ebf2e, "mov", "rsi, rbx"),
    (0x59ebf36, "call", "0x4e48ee0"),
    (0x59ebf75, "mov", "r14, qword ptr [r14 + 0x450]"),
    (0x59ebf7c, "mov", "rbp, qword ptr [r14 + 0x28]"),
    (0x59ebf80, "lea", "rsi, [r14 + 0x1200]"),
    (0x59ebf93, "mov", "edx, 0x810"),
    (0x59ebf98, "call", "r13"),
    (0x59ebf9b, "lea", "rsi, [r14 + 0x1b08]"),
    (0x59ebfaa, "mov", "edx, 0x810"),
    (0x59ebfaf, "call", "r13"),
    (0x59ebfb2, "add", "r14, 0x2410"),
    (0x59ebfc1, "mov", "edx, 0x810"),
    (0x59ebfc9, "call", "r13"),
    (0x59ebfcc, "mov", "edi, 0x1830"),
    (0x59ec03c, "mov", "qword ptr [rsp + 0x110], rbp"),
    (0x59ec044, "mov", "edi, 0xb0"),
    (0x59ec107, "mov", "rcx, r14"),
    (0x59ec10a, "call", "0x59ea8a0"),
    (0x59ea8e7, "mov", "qword ptr [rsp + 8], rcx"),
    (0x59ea906, "lea", "rdx, [rsp + 8]"),
    (0x59ea90e, "call", "0x5bbfe20"),
    (0x566916e, "mov", "rsi, qword ptr [rdi]"),
    (0x56691a9, "call", "0x5444fa0"),
    (0x5444fc0, "mov", "r14, rsi"),
    (0x5444fc6, "lea", "rbx, [rsi + 0x450]"),
    (0x5444ff3, "mov", "rsi, rbx"),
    (0x5444ffb, "call", "0x4e48ee0"),
    (0x544503a, "mov", "r14, qword ptr [r14 + 0x450]"),
    (0x5445041, "mov", "rbp, qword ptr [r14 + 0x28]"),
    (0x5445045, "lea", "rsi, [r14 + 0x1200]"),
    (0x5445058, "mov", "edx, 0x810"),
    (0x544505d, "call", "r13"),
    (0x5445060, "lea", "rsi, [r14 + 0x1b08]"),
    (0x544506f, "mov", "edx, 0x810"),
    (0x5445074, "call", "r13"),
    (0x5445077, "add", "r14, 0x2410"),
    (0x5445086, "mov", "edx, 0x810"),
    (0x544508e, "call", "r13"),
    (0x5445091, "mov", "edi, 0x1830"),
    (0x5445101, "mov", "qword ptr [rsp + 0x110], rbp"),
    (0x5445109, "mov", "edi, 0xb0"),
    (0x4e48ef1, "mov", "r13, qword ptr [rsi]"),
    (0x4e48efd, "je", "0x4e48f72"),
    (0x4e48f29, "je", "0x4e48f72"),
    (0x4e48f4b, "je", "0x4e48fea"),
    (0x4e48f54, "jne", "0x4e48fce"),
    (0x4e48f6d, "jmp", "0x4e490cc"),
    (0x4e48f75, "mov", "rsi, r13"),
    (0x4e48f7e, "call", "0x4e36140"),
    (0x4e4901a, "mov", "rsi, r13"),
    (0x4e49023, "call", "0x4e36140"),
    (0x4e36152, "mov", "r15, rsi"),
    (0x4e36158, "mov", "r14, qword ptr [rsi + 0x28]"),
    (0x4e361a4, "je", "0x4e361f3"),
    (0x4e361c8, "je", "0x4e36285"),
    (0x4e361d1, "jne", "0x4e3626e"),
    (0x4e361ee, "jmp", "0x4e36363"),
    (0x4e361f8, "mov", "rsi, r15"),
    (0x4e361fb, "call", "0x4e4b860"),
    (0x4e362bf, "mov", "rsi, r15"),
    (0x4e362c2, "call", "0x4e4b860"),
    (0x4e4b871, "mov", "r14, rsi"),
    (0x4e4b892, "mov", "qword ptr [rsp + 0xc8], r14"),
    (0x4e4b8d3, "lea", "rsi, [rsp + 0xc8]"),
    (0x4e4b8de, "call", "0x5480950"),
    (0x548095e, "mov", "r15, rsi"),
    (0x54809c1, "mov", "r15, qword ptr [r15]"),
    (0x54809d2, "mov", "edx, 8"),
    (0x54809f6, "mov", "edx, 0x3b"),
    (0x5480a34, "mov", "edx, 5"),
    (0x5480a58, "mov", "edx, 0x11"),
    (0x5480aa7, "mov", "edx, 3"),
    (0x5480ac1, "mov", "rsi, r15"),
    (0x5480ac7, "call", "0x4d93030"),
    (0x5480afe, "lea", "r8, [r15 + 0x7c0]"),
    (0x5480b17, "call", "0x52f8530"),
]
# (function, register, segments): no instruction strictly inside any (lo, hi) segment, in linear order, writes the
# register. Each list of segments covers every path from the defining instruction to the use, given the branches in
# SNAPSHOT_WITNESS (0x4e48ee0 and 0x4e36140 choose a direct or a TLS-instrumented call; both forms are listed). Calls in
# these ranges preserve rbx/rbp/r12-r15 under the SysV ABI.
SNAPSHOT_FLOWS = [
    (0x4fc2330, 'rdx', [(0x4fc2439, 0x4fc2450)]), (0x4fc2330, 'rdx', [(0x4fc255d, 0x4fc2577)]),
    (0x59ebeb0, 'r14', [(0x59ebed0, 0x59ebf75)]), (0x59ebeb0, 'rbx', [(0x59ebf01, 0x59ebf2e)]),
    (0x59ebeb0, 'rcx', [(0x59ec107, 0x59ec10a)]), (0x59ea8a0, 'rcx', [(0x59ea8a0, 0x59ea8e7)]),
    (0x5669160, 'rsi', [(0x566916e, 0x56691a9)]), (0x5444fa0, 'r14', [(0x5444fc0, 0x544503a)]),
    (0x5444fa0, 'rbx', [(0x5444fc6, 0x5444ff3)]),
    (0x4e48ee0, 'r13', [(0x4e48ef1, 0x4e48f75)]),
    (0x4e48ee0, 'r13', [(0x4e48ef1, 0x4e48f72), (0x4e48fcd, 0x4e4901a)]),
    (0x4e36140, 'r15', [(0x4e36152, 0x4e361f8)]),
    (0x4e36140, 'r15', [(0x4e36152, 0x4e361f3), (0x4e3626d, 0x4e362bf)]),
    (0x4e4b860, 'r14', [(0x4e4b871, 0x4e4b892)]), (0x5480950, 'r15', [(0x548095e, 0x54809c1)]),
]
SNAPSHOT_LEAS = {0x59ea8ff: ('rsi', None), 0x54809cb: ('rsi', b"exchange"), 0x5480a2d: ('rsi', b"locus"),
                 0x5480aa0: ('rsi', b"ctx")}
SNAPSHOT_MEMCPY_LOADS = (0x59ebf8c, 0x5445051)
SUBREGS = {'rdx': {'rdx', 'edx', 'dx', 'dl', 'dh'}, 'rcx': {'rcx', 'ecx', 'cx', 'cl', 'ch'},
           'rbx': {'rbx', 'ebx', 'bx', 'bl', 'bh'}, 'rsi': {'rsi', 'esi', 'si', 'sil'},
           'r13': {'r13', 'r13d', 'r13w', 'r13b'}, 'r14': {'r14', 'r14d', 'r14w', 'r14b'},
           'r15': {'r15', 'r15d', 'r15w', 'r15b'}}
# Every function on the reader and writer chains, followed to the first relocation-only root.
CHAIN = [0x4fc0160, 0x4f24a80, 0x4e44fd0, 0x5649060, 0x4fc2330, 0x4f279d0, 0x4e47ca0, 0x5648a30, 0x2accee0, 0x2b1d9a0,
         0x2b26920, 0x4fc4770, 0x4f253f0, 0x4e47060, 0x5648400, 0x5a39630, 0x64b8b18, 0x4fc3490, 0x4f21a90, 0x4e46b50,
         0x5647720, 0x4fc2f30, 0x4f11000, 0x4e462b0, 0x5649df0, 0x5a6cbc0, 0x4fc99a0, 0x4f2a840, 0x4e45700, 0x5647da0,
         0x5a6d760, 0x4fcac10, 0x4f152a0, 0x4e47900, 0x5a34440, 0x64b8a00]
NO_HOOK = b"cannot modify the panic hook from a panicking thread"
SAVE_NAME = b"node save visor_abci_state"


def require(cond, msg):
    if not cond:
        raise ValueError(msg)


def h(x):
    return f"{x:#x}"


def ins_at(img, va):
    f = img.fde_at(va)
    require(f is not None and f['start'] in img.by_start, f"no FDE covers {va:#x}")
    require(img.decoded_to_end(f['start']), f"linear decode stops early in {f['start']:#x}")
    for i in img.insns(f['start']):
        if i.address == va:
            return i
    raise ValueError(f"{va:#x} is not an instruction boundary")


def witness(img, rows):
    for va, mn, ops in rows:
        i = ins_at(img, va)
        require((i.mnemonic, i.op_str) == (mn, ops), f"{va:#x}: {i.mnemonic} {i.op_str} != {mn} {ops}")
    return len(rows)


def slot_of(img, va):
    t = img.control_target(ins_at(img, va))
    require(t[0] == 'slot', f"{va:#x} is not a slot call")
    return t[1]


def mem_disp(i, disp):
    return any(op.type == X86_OP_MEM and op.mem.disp == disp and op.mem.base not in (0, X86_REG_RSP, X86_REG_RIP)
               for op in i.operands)


def locations(img, fn):
    out = set()
    for i in img.insns(fn):
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                try:
                    v = L.location(img, img.rip_target(i, op))
                except Exception:  # noqa: BLE001 - not a Location record
                    v = None
                if v:
                    out.add(v)
    return out


def writer_guard(img):
    n = witness(img, WRITER_WITNESS)
    # rcx carries &engine from 0x4fcae24 to the call; [rsp+0x10] keeps the lock word on every path to the call.
    for i in img.insns(WRITER):
        if 0x4fcae24 < i.address < 0x4fcae48:
            require(not ({i.reg_name(r) for r in i.regs_access()[1]} & {'rcx', 'ecx', 'cx', 'cl', 'ch'}), f"rcx written at {i.address:#x}")
        if 0x4fcac68 <= i.address < 0x4fcae48 or 0x4fcb019 <= i.address < 0x4fcb02b:
            if i.address in (0x4fcac7c, 0x4fcad30):
                continue
            require(not re.match(r"\w+ ptr \[rsp \+ 0x10\],", i.op_str), f"[rsp+0x10] written at {i.address:#x}")
            require(not (i.mnemonic == 'lea' and '[rsp + 0x10]' in i.op_str), f"[rsp+0x10] address taken at {i.address:#x}")
    row = img.row_class(img.func(WRITER), 0x4fcae48 + ins_at(img, 0x4fcae48).size)
    require(row == ('cleanup', 0x4fcb086, ()), f"call 0x4fcae48 row {row}")
    unlock = slot_of(img, 0x4fcb0a3)
    plt = next(x['name'] for x in img.secs if x['address'] and x['address'] <= 0x63f0a50 < x['address'] + x['size'])
    tramp = next(img.md.disasm(img.read(0x63f0a50, 6), 0x63f0a50))
    require(plt.startswith('.plt') and tramp.mnemonic == 'jmp', f"0x63f0a50 in {plt} is not a PLT jump")
    resume = img.control_target(tramp)[1]
    slow = {h(s): sorted(x for x in locations(img, SLOTS[s][1]) if 'parking_lot' in x) for s in (0x64e1000, 0x64e0ff0)}
    require(all(slow.values()), f"slow paths without parking_lot Locations {slow}")
    return {"witness_instructions": n, "engine_pointer_arg": "r15+0x6b0 in rcx at 0x4fcae48",
            "row_of_call_0x4fcae48": [row[0], h(row[1])], "unlock_slow_slot": h(unlock),
            "resume_stub_section": plt, "resume_slot": h(resume), "slow_path_locations": slow}


def reader_paths(img):
    n = witness(img, READER_WITNESS)
    require(slot_of(img, 0x4fc47f7) == 0x64e0fd8, 'save reader slow path slot')
    return {"witness_instructions": n, "shared_slow_slot": h(0x64e0fd8),
            "shared_slow_locations": sorted(x for x in locations(img, 0x5bb1a60) if 'parking_lot' in x)}


def census(img):
    t = img.sec['.text']
    text = img.data[t['offset']:t['offset'] + t['size']]

    def fdes_with(pat):
        out = set()
        for m in re.finditer(re.escape(pat), text):
            f = img.fde_at(t['address'] + m.start())
            if f is not None:
                out.add(f['start'])
        return out
    cand = sorted(fdes_with(b"\xa8\x06\x00\x00") & fdes_with(b"\x40\x0b\x00\x00"))
    rows = {}
    for f in cand:
        require(img.decoded_to_end(f), f"linear decode stops early in {f:#x}")
        ins = img.insns(f)
        if not (any(mem_disp(i, 0x6a8) for i in ins) and any(mem_disp(i, 0xb40) for i in ins)):
            continue
        excl = shared = 0
        for j, b in enumerate(ins):
            if b.mnemonic != 'lock cmpxchg':
                continue
            if any((a.mnemonic, a.op_str) == ('mov', 'ecx, 8') for a in ins[max(0, j - 3):j]):
                excl += 1  # WRITER_BIT 8 swapped in
            if j and (ins[j - 1].mnemonic, ins[j - 1].op_str) == ('lea', 'rcx, [rax + 0x10]'):
                shared += 1  # ONE_READER 0x10 added
        locked = sum(1 for i in ins if i.mnemonic.startswith('lock'))
        rows[h(f)] = {"exclusive_acquires": excl, "shared_acquires": shared, "lock_prefixed": locked}
    return {"prefilter_fdes": len(cand), "runner_layout_fdes": rows}


def chains(img):
    refs = img.refs_many(CHAIN)
    return {h(x): [[k, h(a)] + ([h(w)] if w else []) for k, a, w in refs[x]] for x in CHAIN}


def save_thread(img):
    n = witness(img, SAVE_LOOP_WITNESS)
    nanosleep = [i.address for i in img.insns(0x5a39630)
                 for op in i.operands if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP and img.rip_target(i, op) == 0x64e11e8]
    require(len(nanosleep) == 1 and ins_at(img, nanosleep[0]).op_str.startswith('rbp, '), f"clock_nanosleep loads {nanosleep}")
    vt = [img.slot(0x64b8b18 + 8 * k) or int.from_bytes(img.read(0x64b8b18 + 8 * k, 8), 'little') for k in range(4)]
    require(vt == [('RELATIVE', 0x5a5a230), 8, 8, ('RELATIVE', 0x5a39630)], f"vtable 0x64b8b18 {vt}")
    ro = img.sec['.rodata']
    at = img.data.find(SAVE_NAME, ro['offset'], ro['offset'] + ro['size'])
    require(at >= 0 and img.data.find(SAVE_NAME, at + 1, ro['offset'] + ro['size']) < 0, 'thread name not unique in .rodata')
    name = ro['address'] + at - ro['offset']
    users = sorted({img.fde_at(a)['start'] for k, a, _ in img.refs_many([name])[name]})
    vt_users = sorted({img.fde_at(a)['start'] for k, a, _ in img.refs_many([0x64b8b18])[0x64b8b18]})
    spawns = {h(f): sum(1 for i in img.insns(f) if i.mnemonic == 'call' and img.control_target(i)[:2] == ('slot', 0x64e1750))
              for f in vt_users}
    require(users == vt_users and all(spawns.values()), f"name users {users} vtable users {vt_users} spawns {spawns}")
    return {"witness_instructions": n, "nanosleep_load": h(nanosleep[0]), "name": h(name), "name_and_vtable_users": [h(x) for x in users],
            "spawn_calls_through_0x64e1750": spawns}


def gossip_strings(img):
    got = set()
    for i in img.insns(0x2accee0):
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                b = img.read(img.rip_target(i, op), 22) if img.in_sec('.rodata', img.rip_target(i, op)) else b''
                for s in (b"handle_node_connection", b"got tcp greeting", b"closing gossip stream"):
                    if b.startswith(s):
                        got.add(s.decode())
    require(len(got) == 3, f"gossip handler strings {got}")
    return sorted(got)


def snapshot_read(img):
    n = witness(img, SNAPSHOT_WITNESS)
    for fn, reg, segments in SNAPSHOT_FLOWS:
        for i in img.insns(fn):
            for lo, hi in segments:
                if lo < i.address < hi:
                    hit = {i.reg_name(r) for r in i.regs_access()[1]} & SUBREGS[reg]
                    require(not hit, f"{reg} written at {i.address:#x} between {lo:#x} and {hi:#x}")
    leas = {}
    for va, (reg, text) in SNAPSHOT_LEAS.items():
        i = ins_at(img, va)
        require(i.mnemonic == 'lea' and i.op_str.startswith(reg + ', [rip'), f"{va:#x}: {i.mnemonic} {i.op_str}")
        t = img.rip_target(i, i.operands[1])
        if text is not None:
            require(img.read(t, len(text)) == text, f"{va:#x} -> {t:#x} is not {text!r}")
        leas[h(va)] = [h(t), text.decode() if text else None]
    require(leas[h(0x59ea8ff)][0] == h(0x5669160), f"scheduled callback {leas[h(0x59ea8ff)]}")
    for va in SNAPSHOT_MEMCPY_LOADS:
        i = ins_at(img, va)
        require(i.mnemonic == 'mov' and i.op_str.startswith('r13, qword ptr [rip'), f"{va:#x}: {i.op_str}")
        require(img.rip_target(i, i.operands[1]) == 0x64df508, f"{va:#x} does not load the memcpy slot")
    ranges = []
    for va, mn, ops in SNAPSHOT_WITNESS:
        if 0x5444fa0 <= va < 0x5445292:
            m = re.match(r"(?:lea rsi, \[r14 \+ |add r14, )(0x[0-9a-f]+)", f"{mn} {ops}")
            if m:
                lo = int(m.group(1), 16)
                ranges.append([h(lo), h(lo + 0x810)])
    require(ranges == [['0x1200', '0x1a10'], ['0x1b08', '0x2318'], ['0x2410', '0x2c20']], f"copy ranges {ranges}")
    return {"witness_instructions": n, "register_flows": len(SNAPSHOT_FLOWS), "dispatch_sites": ["0x4fc2450", "0x4fc2577"],
            "context": "runner+0x6b0; state = [ctx+0x450] = [runner+0xb00]", "inline_builder": "0x59ebeb0",
            "scheduler": "0x59ea8a0", "scheduled_callback": leas[h(0x59ea8ff)][0], "builder": "0x5444fa0",
            "encoder_chain": ["0x4e48ee0", "0x4e36140", "0x4e4b860", "0x5480950"],
            "encoder_keys": {"exchange": "map header 0x3b at 0x54809f6", "locus": "map header 0x11 at 0x5480a58",
                             "ctx": "key at 0x5480aa0"},
            "literal_leas": leas, "height_reads": ["0x4e36158", "0x59ebf7c", "0x5445041"],
            "copied_state_ranges": ranges, "copy_allocation": "0x1830", "record_allocation": "0xb0",
            "record_height_offset": "0xa8"}


def analyse(img):
    slots = {}
    for s, want in SLOTS.items():
        got = img.slot(s)
        require(got == want, f"slot {s:#x}: {got} != {want}")
        slots[h(s)] = [want[0], h(want[1]) if isinstance(want[1], int) else want[1]]
    res = {"slots": slots, "writer_guard": writer_guard(img), "readers": reader_paths(img), "census": census(img),
           "references": chains(img), "save_thread": save_thread(img), "gossip_handler_strings": gossip_strings(img),
           "snapshot_read": snapshot_read(img),
           "panic_hook_setter_message_present": img.data.find(NO_HOOK) >= 0}
    return res


def controls(img, base):
    data = bytearray(img.data)

    def patched(edits):
        d = bytearray(data)
        for va, new in edits:
            o = img.off(va)
            d[o:o + len(new)] = new
        return d

    def lp_zero():
        f = img.func(WRITER)
        b, p = img.data, img.off(f['lsda'])
        rows = []

        def uleb(p):
            r = s = 0
            while True:
                x = b[p]
                p += 1
                r |= (x & 0x7f) << s
                s += 7
                if not x & 0x80:
                    return r, p
        p += 1
        tt = b[p]
        p += 1
        if tt != 0xff:
            _, p = uleb(p)
        n, p = uleb(p + 1)
        end = p + n
        while p < end:
            st, p = uleb(p)
            _, p = uleb(p)
            q = p
            _, p = uleb(p)
            rows.append((f['start'] + st, q, p))
            _, p = uleb(p)
        st, q, e = next(r for r in rows if r[0] == 0x4fcae3e)
        d = bytearray(data)
        d[q:e] = bytes([0x80] * (e - q - 1) + [0])
        return d

    movzx = next(i for i in img.insns(0x4fcb590) if i.mnemonic == 'movzx' and '+ 0xb20]' in i.op_str)
    k = bytes(movzx.bytes).find(b"\x20\x0b\x00\x00")
    rel = (0x5648400 - (0x4fcb10d + 5)) & 0xffffffff
    cases = {
        "landing_pad_release_nopped_0x4fcb095": patched([(0x4fcb095, b"\x90" * 5)]),
        "landing_pad_of_row_0x4fcae3e_zeroed": lp_zero(),
        "extra_save_reader_call_at_0x4fcb10d": patched([(0x4fcb10d, b"\xe8" + rel.to_bytes(4, 'little') + b"\x90")]),
        f"flag_offset_0xb20_to_0xb40_at_{movzx.address:#x}": patched([(movzx.address + k, b"\x40\x0b\x00\x00")]),
        "save_sleep_5_to_6_at_0x5a39720": patched([(0x5a39720 + ins_at(img, 0x5a39720).size - 4, (6).to_bytes(4, 'little'))]),
        "snapshot_copy_length_0x810_to_0x800_at_0x5445058": patched([(0x5445059, (0x800).to_bytes(4, 'little'))]),
        "exchange_key_byte_changed_at_0x458fcf": patched([(0x458fcf, b"f")]),
        "callback_state_load_0x450_to_0x458_at_0x544503a": patched([(0x544503d, (0x458).to_bytes(4, 'little'))]),
    }
    cm = img.sec.get('.comment')
    if cm and cm['size'] >= len(NO_HOOK):
        d = bytearray(data)
        d[cm['offset']:cm['offset'] + len(NO_HOOK)] = NO_HOOK
        cases["set_hook_message_planted_in_comment"] = d
    out = {}
    for name, d in cases.items():
        try:
            got = analyse(L.Image(bytes(d), check_digest=False))
            changed = sorted(k for k in base if got.get(k) != base[k])
            out[name] = "changed: " + ",".join(changed) if changed else "UNDETECTED"
        except Exception as e:  # noqa: BLE001
            out[name] = "rejected: " + str(e).splitlines()[0][:100]
    flip = bytearray(data)
    flip[img.off(0x4fcb095)] ^= 1
    try:
        L.Image(bytes(flip))
        out["digest_flip"] = "UNDETECTED"
    except ValueError as e:
        out["digest_flip"] = "rejected: " + str(e)
    require(not any(v == "UNDETECTED" for v in out.values()), f"control not detected {out}")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    a = ap.parse_args()
    img = L.Image(ELF.read_bytes())
    res = analyse(img)
    res["controls"] = controls(img, dict(res))
    if a.write:
        RECORDS.write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
        print(f"wrote {RECORDS.relative_to(ROOT)}")
        return 0
    want = json.loads(RECORDS.read_text())
    require(want == res, "records.json differs from the recomputed result")
    c = res["census"]["runner_layout_fdes"]
    sn = res["snapshot_read"]
    print(f"ok: writer guard released by cleanup pad 0x4fcb086; {len(c)} slow-runner layout functions; "
          f"{len(res['references'])} reference sets; snapshot read of [runner+0xb00] via {sn['builder']} "
          f"({sn['witness_instructions']} witness instructions, {len(sn['copied_state_ranges'])} copied ranges); "
          f"{len(res['controls'])} controls detected")
    return 0


if __name__ == '__main__':
    sys.exit(main())
