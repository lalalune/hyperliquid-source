#!/usr/bin/env python3
"""RE-008 #3928: where a panic caught on the node #115 link-staking writer's three unwind roots ends up.

Static only. The ELF is read and authenticated, and every fact below is re-derived from its bytes, relocations, FDEs and
LSDA call-site tables. The binary is never executed. The Image, reference census and LSDA classifier come from the
landed packet RE-008-node115-link-staking-second-write-exits/verify.py (imported, not copied).

    python3 research/work-items/RE-008-node115-panic-exit-paths/verify.py            # check against records.json
    python3 research/work-items/RE-008-node115-panic-exit-paths/verify.py --write    # rewrite records.json
"""

import argparse
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = ROOT / "research/work-items/RE-008-node115-link-staking-second-write-exits/verify.py"
spec = importlib.util.spec_from_file_location("link_staking_exits", SOURCE)
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_R12, X86_REG_RIP  # noqa: E402

RECORDS = HERE / "records.json"


def require(cond, msg):
    if not cond:
        raise SystemExit("verify failed: " + msg)


# ----- complete reference sets (rel32 call/jmp, RIP-relative operands, RELATIVE words and their uses) -----
REFS = {
    # A. startup blocking task (tokio RawTask vtable 0x6449fb0, poll 0x2b1df60)
    0x2B1DF60: [("word", 0x6449FB0), ("via-word:lea", 0x2B3AC57)],
    0x6449FB0: [("lea", 0x2B3AC57)],
    0x2B3ABA0: [("call", 0x2B4261C)],
    0x2B41B70: [("call", 0x2AF0A5F), ("call", 0x2CBC06B)],
    0x2AF0660: [("call", 0x2AEC151)],
    0x2CBBBE0: [("call", 0x2CB7771)],
    0x2AEAEF0: [("call", 0x2AE4627), ("call", 0x2AE548C)],
    0x2CB6500: [("call", 0x2CDE6F4), ("call", 0x2CDF58B)],
    0x2AE41E0: [("call", 0x2AE1A47), ("call", 0x2B40577)],
    0x2CDE430: [("call", 0x2AE1EEB)],
    0x2B404B0: [("call", 0x2453673)],
    0x24535C0: [("call", 0x2AE2306)],
    0x2AE1690: [("call", 0x2CD83A2)],
    0x2CD8370: [("lea", 0x2CEF8F7)],
    # B. rayon jobs and the two thread_spawn_forever bodies
    0x565DD80: [("lea", 0x4F0D735)],
    0x56696E0: [("lea", 0x59EAE99)],
    0x4F0D6B0: [("call", 0x59ED461)],
    0x59EAE00: [("call", 0x59ED473)],
    0x59EC200: [("call", 0x4FCAE48)],
    0x4FCAC10: [("call", 0x4F1532C), ("call", 0x4F15AE2)],
    0x4F152A0: [("call", 0x4E47A7C), ("call", 0x4E47B9B)],
    0x4E47900: [("call", 0x5A34F0D)],
    0x5A34440: [("word", 0x64B8A18)],
    0x64B8A00: [("lea", 0x5A6CE58)],
    0x2A92960: [("word", 0x64471B8)],
    0x64471A0: [("lea", 0x2AEE351), ("lea", 0x2CB9881)],
    0x64004F0: [("lea", 0x15B76D0)],
    0x15D6070: [("word", 0x64E0B30), ("via-word:call", 0x150AC1C), ("via-word:call", 0x15EC296)],
    0x5C9B030: [("word", 0x64E1740), ("via-word:call", 0x15D60A1), ("via-word:call", 0x2AE61B3),
                ("via-word:call", 0x2CE0234)],
}

# call edges walked upward; each call-site row must be cleanup, none or no-lsda (no catch, no filter)
EDGES = [
    (0x2B41B70, 0x2AF0A5F, 0x2AF0660), (0x2B41B70, 0x2CBC06B, 0x2CBBBE0),
    (0x2AF0660, 0x2AEC151, 0x2AEAEF0), (0x2CBBBE0, 0x2CB7771, 0x2CB6500),
    (0x2AEAEF0, 0x2AE4627, 0x2AE41E0), (0x2AEAEF0, 0x2AE548C, 0x2AE41E0),
    (0x2CB6500, 0x2CDE6F4, 0x2CDE430), (0x2CB6500, 0x2CDF58B, 0x2CDE430),
    (0x2AE41E0, 0x2AE1A47, 0x2AE1690), (0x2AE41E0, 0x2B40577, 0x2B404B0),
    (0x2CDE430, 0x2AE1EEB, 0x2AE1690), (0x2B404B0, 0x2453673, 0x24535C0),
    (0x24535C0, 0x2AE2306, 0x2AE1690), (0x2AE1690, 0x2CD83A2, 0x2CD8370),
    (0x59EC200, 0x4FCAE48, 0x4FCAC10), (0x4FCAC10, 0x4F1532C, 0x4F152A0), (0x4FCAC10, 0x4F15AE2, 0x4F152A0),
    (0x4F152A0, 0x4E47A7C, 0x4E47900), (0x4F152A0, 0x4E47B9B, 0x4E47900), (0x4E47900, 0x5A34F0D, 0x5A34440),
    (0x4F0D6B0, 0x59ED461, 0x59EC200), (0x59EAE00, 0x59ED473, 0x59EC200),
    (0x2B3ABA0, 0x2B4261C, 0x2B41B70),
    # the frames that raise: unwrap in the startup future, the rayon re-raise chain, termination
    (0x64DF6A0, 0x2B42C30, 0x2B41B70),
    (0x5448770, 0x4F0D7E6, 0x4F0D6B0), (0x5448EA0, 0x59EAF43, 0x59EAE00),
    (0x64E6CA0, 0x54487B6, 0x5448770), (0x64E6CA0, 0x5448EE6, 0x5448EA0), (0x64E00F0, 0x5BBEBC1, 0x5BBEBC0),
    (0x64E0B30, 0x15EC296, 0x15EBFA0), (0x64E1740, 0x15D60A1, 0x15D6070),
]

# the boxed thread body is entered through its vtable; that call is not wrapped either
INDIRECT_NO_CATCH = [(0x155FA6B, 0x155FA60)]

# calls whose LSDA row must be a catch-all (filter > 0 with a null type entry): (site, function, landing pad)
CATCHES = [
    (0x2B1E3EE, 0x2B1DF60, 0x2B1F26B, "tokio blocking-task poll: call 0x2774590 (the closure)"),
    (0x565DE5A, 0x565DD80, 0x565DFBA, "rayon StackJob::execute (cold): call 0x5443930"),
    (0x56697B8, 0x56696E0, 0x5669999, "rayon StackJob::execute (cross): call 0x5443930"),
    (0x15B8E7B, 0x15B8E40, 0x15B8F6B, "std thread main: call 0x155fa60 -> boxed FnOnce +0x18"),
]

# single-instruction witnesses: (address, mnemonic, resolved target or None, expected operand text or None)
WITNESS = [
    (0x2B3AC57, "lea", 0x6449FB0, None),
    (0x2B425BD, "lea", 0x60601E, None), (0x2B425CB, "mov", None, "qword ptr [rbx + 0x3d8], 0x1b"),
    (0x2B42612, "lea", 0x6447158, None), (0x2B4261C, "call", 0x2B3ABA0, None),
    (0x2B42621, "mov", None, "qword ptr [rbx + 0x3f0], rax"),
    (0x2B42641, "call", 0x2E4AAE0, None),
    (0x2E4AB71, "mov", None, "rax, qword ptr [rdi + 0x10]"), (0x2E4AB7A, "call", None, "qword ptr [rax + 0x18]"),
    (0x2B4269D, "jne", 0x2B42BD8, None), (0x2B42BFF, "call", 0x2A90E10, None),
    (0x2A90E31, "mov", 0x64E1880, None),
    (0x2B42C11, "lea", 0x605542, None), (0x2B42C1F, "lea", 0x64480B8, None), (0x2B42C30, "call", 0x64DF6A0, None),
    (0x1419318, "lea", 0x2CEF8F0, None), (0x141931F, "call", 0x64DF458, None),
    (0x2CEF8F7, "lea", 0x2CD8370, None), (0x2CEF90F, "call", 0x64E6C30, None),
    (0x5C99F92, "mov", None, "ebx, 0x65"),
    (0x565DD91, "movabs", None, "r12, 0x8000000000000000"),
    (0x565DE5A, "call", 0x5443930, None), (0x565DFE2, "call", 0x64DFE88, None),
    (0x565E00B, "lea", None, "r13, [r12 + 3]"), (0x565DF27, "call", 0x565BE80, None),
    (0x56697B8, "call", 0x5443930, None), (0x56699C1, "call", 0x64DFE88, None),
    (0x4F0D735, "lea", 0x565DD80, None), (0x4F0D744, "call", 0x5BBFE20, None),
    (0x4F0D7BD, "call", 0x64E6CC0, None), (0x4F0D7E6, "call", 0x5448770, None),
    (0x54487B0, "cmp", None, "rdx, 2"), (0x54487B6, "call", 0x64E6CA0, None),
    (0x59EAEA6, "call", 0x5BBFE20, None), (0x59EAF43, "call", 0x5448EA0, None),
    (0x5448EE0, "cmp", None, "rdx, 2"), (0x5448EE6, "call", 0x64E6CA0, None),
    (0x5BBEBC1, "call", 0x64E00F0, None),
    (0x5A6CE51, "lea", 0x93AFE8, None), (0x5A6CE58, "lea", 0x64B8A00, None), (0x5A6CE5F, "mov", None, "esi, 0x1b"),
    (0x5A6CE67, "call", 0x64E1750, None),
    (0x2AEE34A, "lea", 0x605BC9, None), (0x2AEE351, "lea", 0x64471A0, None), (0x2AEE358, "mov", None, "esi, 0x19"),
    (0x2AEE360, "call", 0x64E1750, None),
    (0x2CB987A, "lea", 0x60F021, None), (0x2CB9881, "lea", 0x64471A0, None), (0x2CB9888, "mov", None, "esi, 0x19"),
    (0x2CB9890, "call", 0x64E1750, None),
    (0x15D64A3, "call", 0x15B73C0, None), (0x15B76D0, "lea", 0x64004F0, None),
    (0x15B8E7B, "call", 0x64E1198, None), (0x155FA6B, "call", None, "qword ptr [rsi + 0x18]"),
    (0x15D6686, "lea", 0x469BD1, None), (0x15D6694, "lea", 0x6401308, None),
    (0x15D6573, "mov", None, "byte ptr [rsp + 0x102], 0"), (0x15D657B, "lea", 0x6401320, None),
    (0x15D6582, "lea", None, "rdi, [rsp + 0x48]"), (0x15D6587, "call", 0x15C98C0, None),
    (0x15EC372, "movzx", None, "eax, byte ptr [rdi + 0xba]"),
    (0x15EC3C1, "movabs", None, "rax, 0x3ff0000000000000"), (0x15EC3E0, "call", 0x15EBBE0, None),
    (0x15EC432, "mov", None, "rax, qword ptr [rbx + 0xa8]"), (0x15EC43C, "cmp", None, "rax, 1"),
    (0x15EC467, "call", 0x15B8810, None), (0x15EC4A5, "lea", 0x43782E, None),
    (0x15EC548, "movups", 0x46A374, None), (0x15EC4DA, "call", 0x15FBE20, None), (0x15EC573, "call", 0x15FBE20, None),
    (0x15D65A7, "lea", 0x469BE7, None), (0x15D65AE, "mov", None, "esi, 0x14"), (0x15D65BC, "call", 0x15D60B0, None),
    (0x15D6134, "lea", 0x448CF7, None), (0x15D6177, "mov", None, "byte ptr [rsp + 0x78], 0"),
    (0x15D617C, "lea", 0x64012A0, None), (0x15D6183, "lea", None, "rdi, [rsp + 0x30]"),
    (0x15D6188, "call", 0x15CA570, None),
    (0x15EBFB7, "movzx", None, "eax, byte ptr [rdi + 0x48]"), (0x15EC171, "lea", 0x440F9B, None),
    (0x15EC1F9, "movabs", None, "rax, 0x4034000000000000"), (0x15EC203, "mov", None, "qword ptr [rbx + 0x50], rax"),
    (0x15EC218, "call", 0x15EBBE0, None), (0x15EC221, "je", 0x15EC28E, None),
    (0x15EC223, "mov", None, "byte ptr [rbx + 0x48], cl"), (0x15EC296, "call", 0x64E0B30, None),
    (0x15D6074, "call", 0x64E0B20, None), (0x15D6097, "call", 0x15DC530, None),
    (0x15D609C, "mov", None, "edi, 1"), (0x15D60A1, "call", 0x64E1740, None),
    (0x5C9B03F, "call", 0x5C9D030, None), (0x5C9D03F, "call", 0x64EC980, None),
]

# 0x565dd91 sets r12 = 0x8000000000000000; nothing writes r12 up to the closure call or on the landing-pad path,
# so 0x565e00b's lea r13,[r12+3] yields the JobResult::Panic niche 0x8000000000000003 (callee-saved across 0x5bb19f0)
R12_UNWRITTEN = [(0x565DD9B, 0x565DE5F), (0x565DFBA, 0x565E00B)]

SLOTS = {0x64E1880: 0x5CE1860, 0x64DF6A0: 0x1680C30, 0x64E6C30: 0x5C99970, 0x64DFE88: 0x5BB19F0,
         0x64E6CC0: 0x5BC0B40, 0x64E6CA0: 0x5BBEBC0, 0x64E00F0: 0x5C9AF20, 0x64E1750: 0x15D63C0,
         0x64E1198: 0x155FA60, 0x64E0B30: 0x15D6070, 0x64E1740: 0x5C9B030}
VTABLES = {  # address: words (int = RELATIVE target, ("raw", n) = plain word)
    0x6449FB0: [0x2B1DF60, 0x2B2D620, 0x2B2D0D0, 0x2B16700, 0x2B18DA0, 0x2B181B0, 0x2B2DDC0,
                ("raw", 0x390), ("raw", 0x20), ("raw", 0x30)],
    0x64B8A00: [0x5A579D0, ("raw", 0xB8), ("raw", 8), 0x5A34440],
    0x64471A0: [0x2A93C50, ("raw", 0x718), ("raw", 8), 0x2A92960],
    0x64004F0: [0x15BD430, ("raw", 0x38), ("raw", 8), 0x15B8E40],
}
STRINGS = {
    0x60601E: b"initial_slow_state_for_join", 0x605542: b"called `Result::unwrap()` on an `Err` value",
    0x93AFE8: b"node slow abci_state driver", 0x605BC9: b"node handle client blocks",
    0x60F021: b"node handle client blocks", 0x469BD1: b"failed to spawn thread", 0x469BE7: b"thread_spawn_forever",
    0x46A374: b"crashing because thread_spawn_forever ended",
    0x43782E: b"<crashing because thread_spawn_forever ended with error, err=",
    0x440F9B: b"\xc0\x17 crashing process name=", 0x448CF7: b"\tCrasher: ",
    0x928CB4: b"assertion failed: injected && !worker_thread.is_null()",
    0x9401C8: b"Rayon: detected unexpected panic; aborting",
}
LOCATIONS = {0x6447158: "base/src/lu.rs:116:5", 0x64480B8: "node/src/startup.rs:337:49",
             0x6401308: "base/src/lu.rs:159:64", 0x6401320: "base/src/lu.rs:162:5",
             0x64012A0: "base/src/lu.rs:368:9", 0x64A88B0: "rayon-core/src/registry.rs:521:21"}
JOINERROR_TEXT = (b"task \xc0\x0e was cancelled", b"task \xc0\t panicked", b"task \xc0\x17 panicked with message")


def insn(img, va):
    ins = next(img.md.disasm(img.read(va, 16), va), None)
    require(ins is not None, "no instruction at %#x" % va)
    return ins


def resolved(ins):
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            return ins.address + ins.size + op.mem.disp
    if ins.mnemonic in ("call", "jmp") or ins.mnemonic.startswith("j"):
        op = ins.operands[0]
        if op.type == X86_OP_IMM:
            return op.imm
    return None


def check(img):
    out = {"references": {}, "edges": [], "catches": [], "witnesses": len(WITNESS), "slots": {}, "vtables": {},
           "locations": {}}
    census = img.refs_many(list(REFS))
    for target, expected in REFS.items():
        got = sorted((kind, site) for kind, site, _ in census[target])
        require(got == sorted(expected), "references to %#x: %s" % (target, [(k, hex(s)) for k, s in got]))
        out["references"]["%#x" % target] = ["%s@%#x" % (k, s) for k, s in sorted(expected, key=lambda r: r[1])]
    for callee, site, caller in EDGES:
        ins = insn(img, site)
        require(ins.mnemonic == "call" and resolved(ins) == callee, "edge call at %#x" % site)
        fde = img.fde_at(site)
        require(fde and fde["start"] == caller, "edge %#x lies in %#x" % (site, caller))
        kind = img.row_class(fde, site + ins.size)[0]
        require(kind in ("cleanup", "none", "no-lsda"), "edge %#x row %s" % (site, kind))
        out["edges"].append({"callee": "%#x" % callee, "site": "%#x" % site, "caller": "%#x" % caller, "row": kind})
    for site, fn in INDIRECT_NO_CATCH:
        ins = insn(img, site)
        fde = img.fde_at(site)
        require(fde and fde["start"] == fn, "indirect site %#x in %#x" % (site, fn))
        kind = img.row_class(fde, site + ins.size)[0]
        require(kind in ("cleanup", "none", "no-lsda"), "indirect call %#x row %s" % (site, kind))
        out["edges"].append({"callee": ins.op_str, "site": "%#x" % site, "caller": "%#x" % fn, "row": kind})
    for site, fn, pad, what in CATCHES:
        ins = insn(img, site)
        fde = img.fde_at(site)
        require(fde and fde["start"] == fn, "catch site %#x in %#x" % (site, fn))
        kind, lp, chain = img.row_class(fde, site + ins.size)
        require(kind.startswith("action:catch") and lp == pad and chain[0][0] > 0 and not chain[0][1],
                "catch-all at %#x: %s %#x %r" % (site, kind, lp, chain))
        out["catches"].append({"site": "%#x" % site, "function": "%#x" % fn, "landing_pad": "%#x" % pad,
                               "row": kind, "role": what})
    for va, mnemonic, target, text in WITNESS:
        ins = insn(img, va)
        require(ins.mnemonic == mnemonic, "mnemonic at %#x: %s" % (va, ins.mnemonic))
        if target is not None:
            require(resolved(ins) == target, "target at %#x: %r" % (va, resolved(ins)))
        if text is not None:
            require(ins.op_str == text, "operands at %#x: %s" % (va, ins.op_str))
    for lo, hi in R12_UNWRITTEN:
        for ins in img.insns(0x565DD80):
            if lo <= ins.address < hi:
                require(X86_REG_R12 not in ins.regs_access()[1], "r12 written at %#x" % ins.address)
    out["r12_unwritten"] = ["%#x..%#x" % r for r in R12_UNWRITTEN]
    for slot, target in SLOTS.items():
        require(img.slot(slot) == ("RELATIVE", target), "slot %#x" % slot)
        out["slots"]["%#x" % slot] = "%#x" % target
    for address, words in VTABLES.items():
        for i, word in enumerate(words):
            va = address + 8 * i
            if isinstance(word, tuple):
                require(img.slot(va) is None and int.from_bytes(img.read(va, 8), "little") == word[1],
                        "vtable word %#x" % va)
            else:
                require(img.slot(va) == ("RELATIVE", word), "vtable word %#x" % va)
        out["vtables"]["%#x" % address] = [w[1] if isinstance(w, tuple) else "%#x" % w for w in words]
    for address, text in STRINGS.items():
        require(img.read(address, len(text)) == text, "string at %#x" % address)
    for address, text in LOCATIONS.items():
        require(L.location(img, address) is not None and L.location(img, address).endswith(text),
                "location %#x: %s" % (address, L.location(img, address)))
        out["locations"]["%#x" % address] = text
    targets = {resolved(i) for i in img.insns(0x5CE1860)}
    texts = [img.read(t, 40) for t in targets if t and t < 0x1418254]
    require(all(any(t.startswith(b"\x05" + needle) or needle in t for t in texts) for needle in JOINERROR_TEXT),
            "JoinError Display 0x5ce1860 strings")
    require(img.slot(0x64DF458) == ("GLOB_DAT", "__libc_start_main") or img.slot(0x64DF458) is not None,
            "__libc_start_main slot")
    require(img.slot(0x64EC980) is not None, "exit slot")
    out["external_slots"] = {"0x64df458": str(img.slot(0x64DF458)), "0x64ec980": str(img.slot(0x64EC980))}
    return out


def uleb(n):
    out = bytearray()
    while True:
        byte, n = n & 0x7F, n >> 7
        out.append(byte | (0x80 if n else 0))
        if not n:
            return bytes(out)


def cleanup_patch(img, site):
    """Bytes that set the action of the LSDA call-site row covering `site` to 0 (a cleanup row)."""
    fde = img.fde_at(site)
    ret = site + insn(img, site).size
    st, en, lp, ac, _ = next(r for r in img.lsda_rows(fde) if r[0] <= ret - 1 < r[1])
    b, p = img.data, img.off(fde["lsda"])
    require(b[p] == 0xFF, "LPStart encoding")
    p += 2
    if b[p - 1] != 0xFF:
        while b[p] & 0x80:
            p += 1
        p += 1
    require(b[p] == 0x01, "call-site encoding")
    p += 1
    n = 0
    for shift in range(0, 35, 7):
        n |= (b[p] & 0x7F) << shift
        p += 1
        if not b[p - 1] & 0x80:
            break
    table = b[p:p + n]
    action = uleb(ac)
    row = uleb(st - fde["start"]) + uleb(en - st) + uleb(lp - fde["start"]) + action
    i = table.find(row)
    require(i >= 0 and table.find(row, i + 1) < 0, "row bytes for %#x not unique" % site)
    va = fde["lsda"] + (p - img.off(fde["lsda"])) + i + len(row) - len(action)
    return [(va, b"\x80" * (len(action) - 1) + b"\x00")]


def controls(img):
    """In-memory corruptions with the digest check bypassed; each must be rejected by the named check."""
    lea = 0x2CEF8F7 + 3
    cases = {
        "lang_start 101 -> 102": ([(0x5C99F93, b"\x66")], "operands at 0x5c99f92"),
        "JobResult niche base 0x80.. -> 0x40..": ([(0x565DD9A, b"\x40")], "operands at 0x565dd91"),
        "crasher delay 20.0 -> 21.0": ([(0x15EC201, b"\x35")], "operands at 0x15ec1f9"),
        "C main lea of Rust main +1": ([(lea, (int.from_bytes(img.read(lea, 4), "little", signed=True) + 1)
                                        .to_bytes(4, "little", signed=True))], "references to 0x2cd8370"),
        "tokio poll catch row -> cleanup": (cleanup_patch(img, 0x2B1E3EE), "catch-all at 0x2b1e3ee: cleanup"),
        "rayon cold catch row -> cleanup": (cleanup_patch(img, 0x565DE5A), "catch-all at 0x565de5a: cleanup"),
        "thread main catch row -> cleanup": (cleanup_patch(img, 0x15B8E7B), "catch-all at 0x15b8e7b: cleanup"),
    }
    out = {}
    for name, (changes, expected) in cases.items():
        buf = bytearray(img.data)
        for va, raw in changes:
            o = img.off(va)
            require(buf[o:o + len(raw)] != raw, "control %s changes nothing" % name)
            buf[o:o + len(raw)] = raw
        try:
            check(L.Image(bytes(buf), check_digest=False))
            message = "ACCEPTED"
        except (SystemExit, ValueError, KeyError, StopIteration) as exc:
            message = str(exc).replace("verify failed: ", "")
        require(message.startswith(expected), "control %s: %s" % (name, message))
        out[name] = {"bytes": ["%#x=%s" % (va, raw.hex()) for va, raw in changes], "rejected": message[:90]}
    try:
        L.Image(img.data[:-1] + bytes([img.data[-1] ^ 1]))
        out["digest"] = "ACCEPTED"
    except ValueError as exc:
        out["digest"] = "rejected: " + str(exc)
    require(out["digest"].startswith("rejected"), "digest control")
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="rewrite records.json")
    args = parser.parse_args()
    img = L.Image((ROOT / "artifacts/node/115/hl-node").read_bytes())
    records = {"target": {"path": "artifacts/node/115/hl-node", "sha256": L.PIN, "size": L.SIZE},
               "facts": check(img), "controls": controls(img)}
    if args.write:
        RECORDS.write_text(json.dumps(records, indent=1) + "\n", encoding="utf-8")
    require(json.loads(RECORDS.read_text(encoding="utf-8")) == records, "records.json differs from the re-derived facts")
    f = records["facts"]
    print("ok: %d reference sets, %d no-catch call edges (one indirect), %d catch-all rows, %d instruction witnesses, %d slots, "
          "%d vtables, %d locations" % (len(f["references"]), len(f["edges"]), len(f["catches"]), f["witnesses"],
                                        len(f["slots"]), len(f["vtables"]), len(f["locations"])))
    for name, result in records["controls"].items():
        print("control %-40s %s" % (name, result if isinstance(result, str) else "rejected: " + result["rejected"]))


if __name__ == "__main__":
    main()
