#!/usr/bin/env python3
"""RE-008 #3928: who can read or persist the slow ABCI engine while node #115 waits to exit after a writer panic.

Static only. The ELF is read and authenticated; every fact below is re-derived from its bytes, relocations, FDEs and
LSDA call-site tables. The binary is never executed. The Image, reference census, LSDA classifier and Location reader
come from the landed packet RE-008-node115-link-staking-second-write-exits/verify.py (imported, not copied).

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
}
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


def analyse(img):
    slots = {}
    for s, want in SLOTS.items():
        got = img.slot(s)
        require(got == want, f"slot {s:#x}: {got} != {want}")
        slots[h(s)] = [want[0], h(want[1]) if isinstance(want[1], int) else want[1]]
    res = {"slots": slots, "writer_guard": writer_guard(img), "readers": reader_paths(img), "census": census(img),
           "references": chains(img), "save_thread": save_thread(img), "gossip_handler_strings": gossip_strings(img),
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
    print(f"ok: writer guard released by cleanup pad 0x4fcb086; {len(c)} slow-runner layout functions; "
          f"{len(res['references'])} reference sets; {len(res['controls'])} controls detected")
    return 0


if __name__ == '__main__':
    sys.exit(main())
