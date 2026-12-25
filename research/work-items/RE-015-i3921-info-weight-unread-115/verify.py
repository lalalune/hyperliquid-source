#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-015 #3921: node #115 looks up a weight for each /info request and never reads it back.

Static reading of the pinned ELF plus the offline interpreter tools/x86_115.py. The target is
never executed. Output is observations.txt; see README.md for what each check establishes.

    python3 -B verify.py            # recompute and compare with observations.txt
    python3 -B verify.py --write    # regenerate observations.txt
"""
import importlib.util
import pathlib
import re
import struct
import sys

import capstone

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "reply_bytes_115", ROOT / "research/work-items/RE-015-i3921-info-reply-bytes-115/verify.py")
RB = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(RB)

HANDLER = (0x2E3ED10, 0x2E414D3)
STORE, STORE_ZERO, LOAD = 0x2E3FC38, 0x2E3FC3F, 0x2E408E1    # state +0x4b0 / +0x4b8
TABLE = 0x618238
READY, REPLY_CALL, REPLY_WRITER, RET = 0x2E4081F, 0x2E40B10, 0x2B92590, 0x2E40DF4
WEIGHT = 0x4B0
# Drop glue on the tail. 0x2de05e0 and 0x2de0fd0 take the futures inside the poll state and are
# replaced. 0x2df7c40 takes rsp+0xbe8, the request value whose 0x48 bytes end where the weight
# copy begins, so request_drop() interprets it.
DROPS = (0x2DE05E0, 0x2DE0FD0)
REQUEST_DROP = 0x2DF7C40


def require(ok, label):
    if not ok:
        raise SystemExit("FAILED: " + label)


def listing(img, start, end):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    at = img.offset(start)
    return list(md.disasm(bytes(img.blob[at:at + end - start]), start))


def touches(ins, base, lo, hi):
    """Memory operands [base + disp] of `ins` that overlap [lo, hi)."""
    for op in ins.operands:
        if op.type == capstone.x86.X86_OP_MEM and ins.reg_name(op.mem.base) == base:
            size = 0 if ins.mnemonic == "lea" else op.size
            if op.mem.disp < hi and op.mem.disp + max(size, 1) > lo:
                return True
    return False


def census(img, out):
    rows = listing(img, *HANDLER)
    require(rows[-1].address + rows[-1].size == HANDLER[1], "handler decodes to its end")
    hits = [r.address for r in rows if touches(r, "rbx", WEIGHT, WEIGHT + 16)]
    require(hits == [STORE, STORE_ZERO, LOAD], "state +0x4b0..+0x4c0 accesses: %s" % list(map(hex, hits)))
    weights = struct.unpack_from("<55Q", img.blob, img.offset(TABLE))
    require(set(weights) == {2, 20, 60}, "weight table values")
    out.append("handler %#x..%#x: %d instructions; state +0x4b0..+0x4c0 is written at %#x and %#x and read at %#x only"
               % (*HANDLER, len(rows), *hits))
    out.append("weight table %#x: 55 u64, values %s" % (TABLE, sorted(set(weights))))
    tail = [r for r in rows if LOAD <= r.address <= RET]
    copies = [r.address for r in tail
              if touches(r, "rsp", 0x60, 0x70) or touches(r, "rsp", 0xC30, 0xC40)]
    out.append("stack copies rsp+0x60 / rsp+0xc30 on the way to ret %#x: %s"
               % (RET, " ".join(map(hex, copies))))
    status = [(r.address, r.op_str) for r in rows if r.mnemonic == "mov"
              and re.fullmatch(r"(ebp|bp|eax), 0x(c8|1[9a-f][0-9a-f]|2[0-9a-f]{2})", r.op_str)]
    out.append("status immediates in the handler: " + ", ".join("%#x %s" % s for s in status))


def immediate_429(img, out):
    """Every mov/cmp/push immediate 429 (0x1ad) and every rip-relative 16-bit load of the value 429.
    Candidates come from the byte pattern, so misaligned decodes can only add hits."""
    va, blob = img.text_bytes()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    hits, i = [], blob.find(b"\xad\x01")
    while i >= 0:
        for back in range(1, 10):
            ins = next(md.disasm(blob[i - back:i - back + 15], va + i - back, 1), None)
            if (ins and ins.size in (back + 2, back + 4) and ins.mnemonic in ("mov", "cmp", "push")
                    and ins.op_str.split(",")[-1].strip() == "0x1ad"):
                hits.append((ins.address, "%s %s" % (ins.mnemonic, ins.op_str)))
                break
        i = blob.find(b"\xad\x01", i + 1)
    out.append("immediates 429 in .text: " + (", ".join("%#x %s" % h for h in hits) or "none"))
    loads = []
    for m in re.finditer(rb"(?:\x0f\xb7|\x66\x8b)[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", blob):
        end = va + m.end() + 4
        target = end + struct.unpack_from("<i", blob, m.end())[0]
        try:
            value = struct.unpack_from("<H", img.blob, img.offset(target))[0]
        except (X.EvidenceError, struct.error):
            continue
        if value == 429:
            loads.append((va + m.start(), target))
    out.append("16-bit rip-relative loads of 429: " + (", ".join("%#x <- %#x" % h for h in loads) or "none"))
    text429 = b"rate limit exceeded"
    out.append("text %r occurs %d times in the file" % (text429.decode(), img.blob.count(text429)))
    return hits, loads


class Watch(X.Memory):
    """Records the program counter of each access to the weight words and their copies."""
    ranges, log, pc = (), None, 0

    def bytes_at(self, addr, count):
        for name, lo in self.ranges:
            if addr < lo + 16 and addr + count > lo:
                self.log.append((name, self.pc))
        return super().bytes_at(addr, count)


def tail_run(img, tag, weight, patches=None):
    """0x2e4081f (reply ready) to ret. Returns status, the call's stack image, the poll result."""
    m, heap = RB.machine(img, patches)
    mem = m.memory
    mem.__class__ = Watch
    mem.log = []
    state, reply = heap.take(0x1000), heap.take(0x1000)
    rsp = X.STACK_TOP - 0x4000
    for at in (state, reply):
        mem.put_bytes(at, b"\0" * 0x1000)
    m.regs = [X.POISON] * 16
    m.regs[X.RSP], m.regs[X.RBX], m.regs[X.R15] = rsp, state, reply
    mem.put_bytes(state + WEIGHT, struct.pack("<2Q", *weight))
    mem.write(state + 0x398, 8, state + 0xF00)                    # Arc with a second owner
    mem.write(state + 0xF00, 8, 2)
    for slot in (0x0, 0x18, 0x20, 0x28, 0x48, 0x58, 0x78):         # pointers saved by the prologue
        mem.write(rsp + slot, 8, reply + 0x200 + slot * 8)
    mem.write(rsp + 0x18, 8, reply)
    mem.write(reply + 0x200 + 0x20 * 8 + 0x464, 1, 1)
    mem.write(rsp + 0xEC8, 8, tag)
    for i in range(0xA0 // 8):
        mem.write(rsp + 0xED0 + 8 * i, 8, 0x5100 + i)
    for target in DROPS:
        m.calls[target] = lambda _m: None
    seen = {}

    def writer(mm):
        seen["status"] = mm.regs[X.RDX] & 0xFFFFFFFF
        seen["reply"] = mem.bytes_at(mm.regs[X.RSI], 0xA8)
        require(mm.regs[X.RSI] == rsp + 0x100, "reply pointer")
        mem.put_bytes(mm.regs[X.RDI], bytes(range(0x80)))
    if tag != 4:
        m.calls[REPLY_WRITER] = writer
    mem.ranges = (("state+0x4b0", state + WEIGHT), ("rsp+0xc30", rsp + 0xC30))
    m.real = m.real - set(DROPS) - ({REPLY_WRITER} if tag != 4 else set())
    pc, steps = READY, 0
    while pc != RET:
        steps += 1
        require(steps < 100000, "step limit")
        mem.pc = pc
        if pc == REPLY_CALL:
            seen["status"] = m.regs[X.RDX] & 0xFFFFFFFF if tag == 4 else None
            seen["copy"] = struct.unpack("<2Q", X.Memory.bytes_at(mem, rsp + 0xC30, 16))
        row = m.cache.get(pc)
        if row is None:
            row = m.cache[pc] = X.decode(m.read_code, pc)
        pc = m.step(row)
    result = mem.bytes_at(reply, 0x80)
    body = b""
    if tag == 4:
        body = result
    log = sorted(set(mem.log))
    return dict(status=seen["status"], copy=seen["copy"], reply=seen.get("reply"), result=result,
                body=body, log=log, steps=steps)


POISONED = X.POISON
PAIRS = [(0, 0), (2, 0), (20, 0), (60, 0), (1200, 0), (2 ** 64 - 1, 2 ** 64 - 1)]


def replay(img, out, patches=None):
    ok = True
    for tag in (0, 1, 2, 4):
        runs = [tail_run(img, tag, w, patches) for w in PAIRS]
        want = 500 if tag == 4 else 200
        same = all(r["result"] == runs[0]["result"] and r["reply"] == runs[0]["reply"] for r in runs)
        status = {r["status"] for r in runs}
        reads = {x for r in runs for x in r["log"]}
        copied = all(r["copy"] == w for r, w in zip(runs, PAIRS))
        good = same and status == {want} and copied and reads == {("state+0x4b0", LOAD)}
        ok &= good
        out.append("tail %#x..%#x, reply tag %d, %d weights: status %s, poll result %s, weight reads %s, %d steps"
                   % (READY, RET, tag, len(PAIRS), "/".join(map(str, sorted(status))),
                      "equal" if same else "DIFFERS",
                      " ".join("%s@%#x" % r for r in sorted(reads)), runs[0]["steps"]))
    return ok


def request_drop(img, out, patches=None):
    """The real drop of {"type":"meta"} and four scalar/array values at rsp+0xbe8."""
    high = 1 << 63
    total = 0
    for name in ("null", "number", "string", "array", "object"):
        m, heap = RB.machine(img, patches)
        mem = m.memory
        mem.__class__ = Watch
        mem.log = []
        at = X.STACK_TOP - 0x80
        text = lambda size: heap.take(size)  # noqa: E731
        words = [POISONED] * 9
        if name in ("null", "number"):
            words[0] = high | (0 if name == "null" else 2)
        elif name == "string":
            words[:4] = [high | 3, 7, text(7), 7]
        elif name == "array":
            item = heap.take(0x48)
            mem.put_bytes(item, struct.pack("<4Q", high | 3, 4, text(4), 4))
            words[:4] = [high | 4, 1, item, 1]
        else:
            entry = heap.take(0x68)
            mem.put_bytes(entry, struct.pack("<3Q", 4, text(4), 4))
            mem.put_bytes(entry + 0x18, struct.pack("<4Q", high | 3, 4, text(4), 4))
            table = heap.take(0x34)
            words[:7] = [1, entry, 1, table + 0x20, 3, 2, 1]
        mem.put_bytes(at, struct.pack("<9Q", *words))
        mem.put_bytes(at + 0x48, struct.pack("<2Q", 60, 0))
        mem.ranges = (("weight", at + 0x48),)
        m.run(REQUEST_DROP, {X.RDI: at})
        reads, mem.ranges = mem.log, ()
        if reads or heap.live or mem.bytes_at(at + 0x48, 16) != struct.pack("<2Q", 60, 0):
            return False
        total += m.steps
    out.append("request drop %#x on 5 values: every block freed at its size, the 16 weight bytes after "
               "the 0x48-byte value never read or written, %d steps" % (REQUEST_DROP, total))
    return True


def main():
    img = X.load_image()
    out = []
    census(img, out)
    hits, loads = immediate_429(img, out)
    require(not loads and [h[0] for h in hits] == [0x5C450EF], "429 census")
    require(img.blob.count(b"rate limit exceeded") == 0, "limiter text")
    require(replay(img, out), "tail replay")
    require(request_drop(img, out), "request drop")
    controls = [
        ("status picks 500 unless the reply tag is 4 (cmovel -> cmovnel, 0x2e40836)", {0x2E40836: 0x45}),
        ("weight load reads state +0x4c0 (0x2e408e5)", {0x2E408E5: 0xC0}),
        ("status argument cleared (mov edx, ebp -> xor edx, edx, 0x2e40b0e)", {0x2E40B0E: 0x31, 0x2E40B0F: 0xD2}),
    ]
    for label, patch in controls:
        try:
            caught = not replay(img, [], patch)
        except (SystemExit, X.Halt, X.EvidenceError, RB.Fail):
            caught = True
        require(caught, "control accepted: " + label)
        out.append("control rejected: " + label)
    # The number of entries is read from +0x48 instead of +0x10 (0x23243de: mov r12, [rdi+0x10]).
    require(img.blob[img.offset(0x23243E1)] == 0x10, "control byte")
    try:
        caught = not request_drop(img, [], {0x23243E1: 0x48})
    except (X.Halt, X.EvidenceError, RB.Fail):
        caught = True
    require(caught, "control accepted: request drop")
    out.append("control rejected: request drop reads its entry count at the weight (0x23243e1)")
    text = "\n".join(out) + "\n"
    print(text, end="")
    path = HERE / "observations.txt"
    if "--write" in sys.argv[1:]:
        path.write_text(text)
    require(path.read_text() == text, "observations.txt differs")
    print("verify: ok")


if __name__ == "__main__":
    main()
