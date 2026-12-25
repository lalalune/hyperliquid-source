#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-015 #3921: node #115 puts no axum layer between its router and the /info handler.

Follows the /info route of node/src/node.rs from its handler to the task that serves port 3001.
Static reading of the pinned ELF; the target is never executed.

    python3 -B route.py            # recompute and compare with route.txt
    python3 -B route.py --write    # regenerate route.txt
"""
import sys

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

import verify as W                              # the same packet: listing(), require(), RB, X

X, require, listing = W.X, W.require, W.listing

POLLER = (0x2AEDDFA, 0x2AEE22B)                 # /info route, bind address, start of the server task
BUILD_INFO, ROUTE, MEMCPY = 0x2CF9E80, 0x2D4C430, 0x64DF508
START_TASK = 0x64E1748
SERVER_TASK, SERVER_POLL = 0x2AE1360, 0x2A1D950
PANICS = {0x63F0A50}                            # _Unwind_Resume@plt


def calls(img, start, end):
    """Every call from `start` to `end` as (site, target or None, slot or None)."""
    out = []
    for r in listing(img, start, end):
        if r.mnemonic != "call":
            continue
        op = r.operands[0]
        if op.type == W.capstone.x86.X86_OP_IMM:
            out.append((r.address, op.imm, None))
        elif op.type == W.capstone.x86.X86_OP_MEM and r.reg_name(op.mem.base) == "rip":
            out.append((r.address, None, r.address + r.size + op.mem.disp))
        else:
            out.append((r.address, None, None))
    return out


def rip_leas(img, start, end):
    return {r.address: r.address + r.size + r.operands[1].mem.disp for r in listing(img, start, end)
            if r.mnemonic == "lea" and r.reg_name(r.operands[1].mem.base) == "rip"}


def text(img, at, size):
    off = img.offset(at)
    return bytes(img.blob[off:off + size])


def route_chain(img, out):
    rel = img.relative()
    rows = calls(img, *POLLER)
    direct = [(a, t) for a, t, _ in rows if t is not None]
    # 0x2e35c80 is Router::new, used when the /evm route has not made a router.
    require([t for _, t in direct] == [BUILD_INFO, 0x2E35C80, ROUTE], "direct calls of the poller part")
    leas = rip_leas(img, *POLLER)
    require(text(img, leas[0x2AEDEA1], 5) == b"/info", "route path")
    out.append("poller %#x..%#x: direct calls %s; the route path at %#x is /info" % (
        *POLLER, " ".join("%#x->%#x" % d for d in direct), leas[0x2AEDEA1]))
    ins = {r.address: "%s %s" % (r.mnemonic, r.op_str) for r in listing(img, *POLLER)}
    # MethodRouter: built at rsp+0x3210, copied to rsp+0x3e0, passed as the fifth argument.
    # Router: result at rsp+0x1bd0, copied to rsp+0x1880, to state +0xc10, to rsp+0x3210.
    want = {0x2AEDDFA: "lea rdi, [rsp + 0x3210]", 0x2AEDE83: "lea r14, [rsp + 0x3e0]",
            0x2AEDE8B: "lea rsi, [rsp + 0x3210]", 0x2AEDE93: "mov edx, 0x100",
            0x2AEDE98: "mov rdi, r14", 0x2AEDEC4: "mov r8, r14",
            0x2AEDEAF: "lea rdi, [rsp + 0x1bd0]", 0x2AEDEDB: "lea rsi, [rsp + 0x1bd0]",
            0x2AEDEE3: "mov edx, 0xa0", 0x2AEDEE8: "mov rdi, r15", 0x2AEDECC: "lea r14, [rbx + 0xc10]",
            0x2AEDEFC: "mov rdi, r14", 0x2AEDEFF: "mov rsi, r15", 0x2AEDF7D: "lea rsi, [rbx + 0xc10]",
            0x2AEDF8B: "lea rdi, [rsp + 0x3210]", 0x2AEDF93: "mov edx, 0xa0",
            0x2AEDFA9: "mov word ptr [rsp + 0x1bd6], 0xbb9"}
    for at, op in want.items():
        require(ins.get(at) == op, "%#x is %r" % (at, ins.get(at)))
    slots = {s for _, t, s in rows if t is None and s is not None}
    require(START_TASK in slots and rel[START_TASK] == 0x15D6310, "task start")
    # The started task is the 0x280-byte box {router, address, state} with vtable 0x6447230.
    require(0x6447230 in rip_leas(img, 0x2AEE1DE, POLLER[1]).values(), "task vtable")
    require(rel[0x6447230 + 0x18] == SERVER_TASK, "task poll")
    out.append("the 0x100-byte method router and the 0xa0-byte router move by memcpy only between these "
               "calls; the listener port is %d and the started task polls %#x" % (0xBB9, SERVER_TASK))
    # The /info method router: one boxed handler, the POST filter, one `on` call.
    built = [(a, t) for a, t, _ in calls(img, BUILD_INFO, BUILD_INFO + 332)
             if t is not None and t not in PANICS]
    # 0x2dfcf00 and 0x2dfdda0 are the drops of the unwind path behind the ret at 0x2cf9f90.
    require([t for a, t in built if a < 0x2CF9F90] == [0x2D4ADF0], "calls of the /info constructor")
    leas = rip_leas(img, BUILD_INFO, BUILD_INFO + 332)
    require(0x2DD6B50 in leas.values() and 0x64504B8 in leas.values(), "/info endpoint")
    out.append("constructor %#x: normal path calls %#x (MethodRouter::on_endpoint) once; the endpoint is the "
               "boxed handler of vtable 0x64504b8 with conversion 0x2dd6b50" % (BUILD_INFO, 0x2D4ADF0))
    require(0x64513F8 in rip_leas(img, 0x2DD6B50, 0x2DD6B50 + 127).values(), "service vtable")
    require(rel[0x64513F8 + 0x20] == 0x2E4C860, "service call slot")
    require(0x6452F58 in rip_leas(img, 0x2E4C860, 0x2E4C860 + 347).values(), "future vtable")
    require(rel[0x6452F58 + 0x18] == 0x2E3ED10, "poll slot")
    out.append("conversion 0x2dd6b50 -> service vtable 0x64513f8, call 0x2e4c860 -> future vtable 0x6452f58, "
               "poll 0x2e3ed10 (the handler)")
    require(SERVER_POLL in [t for _, t, _ in calls(img, SERVER_TASK, SERVER_TASK + 801)], "server poll")
    out.append("task poll %#x calls the hyper server poll %#x" % (SERVER_TASK, SERVER_POLL))


def service_entry(img, out):
    """A new request reaches the jump to its arm without a call or a condition."""
    first, last = 0x297390E, 0x2973996
    blob = bytes(img.blob[img.offset(first):img.offset(last) + 2])
    ops = [i.mnemonic for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(blob, first)]
    require(ops[-1] == "jmp", "jump to the arm")
    require(not [o for o in ops[:-1] if o[0] == "j" or o in ("call", "ret")], "straight line")
    out.append("service 0x29738e0: %d instructions from %#x to the arm jump %#x, no call and no branch"
               % (len(ops), first, last))


def main():
    img = X.load_image()
    out = []
    route_chain(img, out)
    service_entry(img, out)
    controls = [("the route call goes to another function (0x2aedec8)", 0x2AEDEC8),
                ("the router copy reads another source (0x2aededf)", 0x2AEDEDF),
                ("the endpoint has another conversion (0x2cf9f2b)", 0x2CF9F2B),
                ("the service has another call slot (0x2dd6b50 body)", None)]
    for label, at in controls:
        bad = X.Image(bytearray(img.blob))
        if at is None:
            bad.relative()[0x64513F8 + 0x20] ^= 1
        else:
            bad.blob[bad.offset(at)] ^= 1
        try:
            route_chain(bad, [])
        except (SystemExit, X.EvidenceError):
            out.append("control rejected: " + label)
        else:
            raise SystemExit("control accepted: " + label)
    text_ = "\n".join(out) + "\n"
    print(text_, end="")
    path = W.HERE / "route.txt"
    if "--write" in sys.argv[1:]:
        path.write_text(text_)
    require(path.read_text() == text_, "route.txt differs")
    print("route: ok")


if __name__ == "__main__":
    main()
