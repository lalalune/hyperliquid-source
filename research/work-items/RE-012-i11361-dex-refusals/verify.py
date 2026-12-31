#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361. Interpret a #115 /info handler slice for four DEX readers.

The ELF is data only. Print Main-only vectors on stdout and additional observations
and controls on stderr. No fixture, shared interpreter or artifact is modified.
"""
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "token_annotation_115", HERE.parent / "RE-015-i3921-token-annotation-115/replay.py")
T = importlib.util.module_from_spec(spec)
spec.loader.exec_module(T)
X, D, R, require = T.X, T.D, T.R, T.require
# Locations of the same lock xadd [rdi], rax as in the imported interpreter extension.
T.XADD = (0x2A4AE8A, 0x2A3DFBC, 0x2A4483A, 0x2A50FB4)

# Descriptor index -> label, dispatch arm, name length check, ready error branch.
ROUTES = {
    9: ("openOrders", 0x2975F58, 0x297AEAC, 0x2974CE0),
    11: ("frontendOpenOrders", 0x2975DCD, 0x2A3DAFB, 0x297519D),
    32: ("perpDexLimits", 0x2976623, 0x2968854, 0x29754A8),
    38: ("perpDexStatus", 0x297690D, 0x2968B84, 0x29753AF),
}
USER = bytes(range(1, 21))
NAMES = ("", "ALL_DEXS", "all_dexs", "ALL_DEXSx", "Main", "ABC", "x" * 100, "x" * 101,
         "é" * 50, "é" * 50 + "x")
H = X.HEAP_BASE
ARC, STATE, CX, BOOKS, FRAME = (H + off for off in (0x13000, 0x14000, 0x15000, 0x16000, 0x20000))
SP = X.STACK_TOP - 0x2000
REFS = (STATE - 0x10, ARC, ARC + 0x10)
OUT = SP + 0xA38
# Two vector stores in the successful limits reader are absent from the shared decoder.
STORES = {
    0x297BB09: ("66410f174f28", 0x28, 64),  # movhpd [r15+0x28], xmm1
    0x297BB15: ("66410f134f38", 0x38, 0),   # movlpd [r15+0x38], xmm1
}


def setup(run, index, dex, rows):
    mem = run.m.memory
    # A None row is Main, identified by the +0x378 niche.
    run.registry(rows)
    mem.put_bytes(BOOKS, bytes(0x200 * len(rows)))
    for i in range(len(rows)):
        row = D.ROWS + D.ROW * i
        mem.write(row + 0x50, 8, i)
        mem.write(row + 0x4A8, 8, -122 if i == 0 else 1_234_567)
        mem.write(BOOKS + 0x200 * i + 8, 8, 8)  # empty order-book vector
    mem.write(D.STATE + 0x4638, 8, BOOKS)
    mem.write(D.STATE + 0x4640, 8, len(rows))
    mem.write(D.STATE + 0x4650, 8, 8)  # empty spot books
    mem.write(STATE + 0xB00, 8, D.STATE)
    mem.write(STATE + 0x128, 4, T.NANOS_NONE)

    # Locals at 0x2e3fff0. Empty outer payload, active poll, fixed clock, no contention.
    mem.write(SP, 8, FRAME + 0x3A0)
    mem.write(SP + 0x18, 8, D.OUT)
    mem.write(SP + 0x30, 8, CX)
    mem.write(SP + 0x78, 8, FRAME + 0x522)
    mem.write(FRAME + 0x468, 8, D.I64_MIN)
    mem.write(FRAME + 0x4C0, 8, T.NOW[0])
    mem.write(FRAME + 0x4C8, 4, T.NOW[1])
    request = FRAME + 0x528
    mem.write(request, 8, D.I64_MIN + index - 1)
    run.string(request + 8, dex.encode())
    if index in (9, 11):
        mem.put_bytes(request + 0x20, USER)
    for i, at in enumerate(REFS):
        mem.write(request + 0x40 + i * 8, 8, at)
        mem.write(at, 8, 2)
    regs = run.m.regs
    regs[X.RSP], regs[X.RBX], regs[X.R12] = SP, FRAME, request


def interpret(img, index, dex, rows=(None,), patches=None):
    run = T.Run(img, patches)
    setup(run, index, dex, rows)
    m, rd = run.m, run.read
    seen = set()
    pc = 0x2E3FFF0
    for steps in range(1, 20001):
        if pc == 0x2E40B15:  # first instruction after response conversion
            break
        seen.add(pc)
        if pc == 0x2E4021D:  # service returned
            service = rd(SP + 0x100)
            error = rd(SP + 0x110, 2) if service == 0x39 else None
        if pc == 0x2E40B10:
            tag, status = rd(m.regs[X.RSI]), m.regs[X.RDX]
        if pc in STORES:
            raw, offset, shift = STORES[pc]
            require(m.read_code(pc, 6).hex() == raw, "limits lane store")
            m.memory.write(m.regs[X.R15] + offset, 8, m.xmm[1] >> shift)
            pc += 6
            continue
        row = m.cache.get(pc)
        if row is None:
            row = m.cache[pc] = X.decode(m.read_code, pc)
        pc = m.step(row)
    else:
        raise ValueError("instruction limit")

    _, arm, bound, ready = ROUTES[index]
    require({0x29738E0, arm, bound, ready, 0x2975C0C, 0x2E403EE, 0x2B92590} <= seen, "route")
    require(not run.stubbed and not run.recorded, "unexpected helper stub")
    require(rd(STATE + 0x6A8) == 0 and all(rd(a) == 1 for a in REFS), "lock and reference counts")
    if error is None:
        require(tag == 3 and 0x2F00C30 in seen and 0x29754F8 not in seen, "success selector")
    else:
        require(tag == 4 and {0x29754BF, 0x29754F8, 0x2E4072B, 0x2E4A270} <= seen, "error join")
        require(0x2F00C30 not in seen, "success selector on error")
    require(rd(OUT + 0x68, 2) == status and rd(OUT + 0x28) == 1, "status and header count")
    entry, boxed = rd(OUT + 0x20), rd(OUT + 0x70)
    require((rd(entry + R.BUCKET_KEY_TAG), rd(entry + R.BUCKET_KEY_STD, 1)) == (0, 29), "header key")
    value = m.memory.bytes_at(rd(entry + R.BUCKET_VALUE_PTR), rd(entry + R.BUCKET_VALUE_LEN))
    require(value == b"application/json", "header value")
    body = m.memory.bytes_at(rd(boxed + 8), rd(boxed + 16)).decode()
    return (D.LOOKUP in seen, service, error, tag, status, body, steps - 1)


def note(line):
    print(line, file=sys.stderr)


def main():
    digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    img = X.load_image(expected=digest)
    note(f"Linux x86-64 node #115 {digest}")
    require(img.relative()[0x6441E80 + 24] == 0x29738E0, "service poll relocation")
    for va in (0x2E3ED10, 0x29738E0, 0x446AF70, 0x2B92590, 0x2E4A270, 0x2F00C30):
        start, end = img.exact_fde(va)
        require(start == va, "FDE")
        note(f"FDE {start:#x}..{end:#x}")
    for va in (0x2E4021A, 0x2973988, 0x2B7C502, 0x446B011, 0x29754F8, 0x2975C0C, 0x2E403EE,
               0x2E4072B, 0x2E4082B, 0x2E40835, 0x2E40B10, 0x2B925B3):
        offset = img.offset(va)
        ins = next(T.cs.disasm(img.blob[offset:offset + 15], va))
        note(f"{va:#x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}")
    print("request\tbytes\tlookup\tservice\terror\treply\tstatus\tbody\tsteps")
    for index, (kind, arm, bound, ready) in ROUTES.items():
        slot = 0x643A9E0 + 16 * index
        at = img.offset(img.relative()[slot])
        size, = struct.unpack_from("<Q", img.blob, img.offset(slot + 8))
        require(img.blob[at:at + size] == kind.encode(), "request descriptor")
        note(f"[{index}] {kind} arm={arm:#x} bound={bound:#x} ready={ready:#x}")
        for dex in NAMES:
            request = {"type": kind, "dex": dex}
            if index in (9, 11):
                request["user"] = "0x" + USER.hex()
            query = json.dumps(request, separators=(",", ":"), sort_keys=True)
            lookup, service, err, reply, status, body, steps = interpret(img, index, dex)
            size = len(dex.encode())
            all_orders = index in (9, 11) and dex == "ALL_DEXS"
            require(lookup == (size <= 100 and not all_orders), "lookup")
            if not dex or all_orders:
                require(status == 200 and err is None, "Main or all orders")
            else:
                require(err == (0x158 if size > 100 else 0x156), "refusal")
                require((status, body) == (500, "null"), "error bytes")
            print(query, size, int(lookup), hex(service), hex(err) if err else "-", reply,
                  status, body, steps, sep="\t")
        for dex, expected in (("ABC", 200), ("abc", 500)):
            lookup, service, error, tag, status, body, steps = interpret(img, index, dex, rows=(None, b"ABC"))
            require(lookup and status == expected, "custom registry")
            note(f"  Main+ABC dex={dex} service={service:#x} reply={tag} {status} {body} steps={steps}")
        empty = interpret(img, index, "ABC", rows=())
        require(empty[0] and empty[2] == 0x156 and empty[4:6] == (500, "null"), "empty registry")
        note(f"  zero rows dex=ABC error={empty[2]:#x} {empty[4]} {empty[5]} steps={empty[6]}")
        # Move the guard by one byte in the interpreter overlay only.
        changed = interpret(img, index, "x" * 101, patches={bound + 3: 0x66})
        require(changed[0] and changed[2] == 0x156, "guard control")
        note("  control 101 -> 102 reached lookup and returned 0x156 for 101 bytes")
    for index in (9, 11):
        changed = interpret(img, index, "ALL_DEXS", patches={0x2B7C504: 0x40})
        require(changed[0] and changed[4:6] == (500, "null"), "all-DEX control")
        note(f"[{index}] control 0x2b7c504 41 -> 40 rejected ALL_DEXS")
    changed = interpret(img, 38, "ABC", patches={0x2E4082C: 0xF5})
    require(changed[4:6] == (501, "null"), "status control")
    note("control 0x2e4082c f4 -> f5 produced 501 null")


if __name__ == "__main__":
    main()
