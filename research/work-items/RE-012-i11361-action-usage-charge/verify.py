#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: every admitted, unexpired action charges its weight to usage row +0x08.

Node #115 0x54848e0 and 0x54851a0 (offset 0x8c0) take the ordinary branch at 0x5484e05 /
0x54856c5 when the action has no expiry or has not expired. Before the dispatch call at
0x5484f4d / 0x548580d they add the action weight (slot 0x64e4f20 -> 0x36c5a80) to row +0x08 of
the user entry in the map at exchange +0x968 / +0x14d8 with saturation and copy the 12-byte clock
at exchange +0x60 to row +0x30. That map and row word are the ones 0x2a8a600 and the rate budget
0x2b91990 read for userRateLimit `nRequestsUsed`.

The emulation reuses the interpreter and prepared stack of RE-005-node115-action-signing
(expiry.py), which stopped at the ordinary branch. It runs on from there to the dispatch call.
The target is never executed. Prints the observations; with --write it rewrites ordinary.tsv.
observations.txt beside this file must equal the output.
"""
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_nonce_admission_115 as m  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WEIGHT = 0x36c5a80
LIMIT = 2**64 - 1
SP, INPUT, KEY, ROW = m.STACK_TOP - 0x1000, m.CTX + 0x6000, bytes(range(20)), m.CTX + 0x7000
SELECTED = m.CTX + 0x7800
# (FDE start, map base, ordinary branch, error return, dispatch call, dispatch callee)
BODIES = [(0x54848e0, 0x968, 0x5484e05, 0x5484df0, 0x5484f4d, 0x55f4d60),
          (0x54851a0, 0x14d8, 0x54856c5, 0x54856b0, 0x548580d, 0x55f4760)]


def require(test, message):
    if not test:
        raise SystemExit(f"FAILED: {message}")


def put_action(mem, count):
    """Action tag 14 (index 14 of the 0x36c5a80 table, weight max(1, word +0x18))."""
    p = INPUT + 16
    mem.put_bytes(p, bytes(0x130))
    mem.write(p, 8, 0x86 + 14)
    mem.write(p + 24, 8, count)
    return p


def probe(machine, body, nonce, expires, count, charged, present):
    start, base, ordinary, error, dispatch, callee = body
    delta = start - 0x54848e0
    clock = (m.pack_date(2026, 1), 1, 123456789)
    stamp = struct.pack("<III", *clock)
    m.build(machine, ([], 10, 0, nonce, None, *clock, 0, 0))
    mem = machine.memory
    first, mapping = (0xb40, 0x3af0) if not delta else (0x16b0, 0x4660)
    mem.put_bytes(m.CTX + 0x60, stamp)
    mem.write(m.CTX + first, 8, 3)
    mem.write(m.CTX + first + 8, 8, 2)
    mem.put_bytes(m.ADDR_AT, bytes([0x77]) * 20)
    mem.put_bytes(SELECTED, bytes([0x55]) * 20)
    mem.put_bytes(SP + 0x1d0, KEY)
    mem.write(SP + 8, 8, m.ADDR_AT)
    mem.write(SP + 16, 8, m.CTX)
    mem.write(SP + 0x20, 8, SELECTED)
    mem.write(SP + 40, 8, INPUT)
    mem.write(INPUT, 8, int(expires is not None))
    mem.write(INPUT + 8, 8, expires or 0)
    action = put_action(mem, count)
    mem.write(INPUT + 0x148, 8, nonce)
    # An existing row holds `charged` and a zero stamp. A vacant entry is filled by
    # or_default; the hook gives it the zero row that Default builds.
    mem.write(ROW + 8, 8, charged if present else 0xDEADBEEF)
    mem.put_bytes(ROW + 0x30, bytes(12))
    machine.regs = [m.POISON] * 16
    machine.regs[m.RSP], machine.regs[m.R13] = SP, m.FOUT
    seen = []

    def lookup(cpu):
        require(cpu.regs[m.RDI] == m.CTX + mapping, "nonce map")
        seen.append("ring")
        cpu.regs[m.RAX] = m.SET

    def hash_key(cpu):
        require(cpu.regs[m.RDI] == mem.read(m.CTX + base + 0x38, 8), "hash key 0")
        require(cpu.regs[m.RDX] == m.ADDR_AT, "charged user is the signer at stack +8")
        seen.append("hash")
        cpu.regs[m.RAX] = 123

    def find(cpu):
        require(cpu.regs[m.RDI] == m.CTX + base + 0x18, "probe table")
        seen.append("find")
        cpu.regs[m.RAX] = 0x4242 if present else 0

    def or_default(cpu):
        entry = cpu.regs[m.RDI]
        require(mem.read(entry + 8, 8) == m.CTX + base, "entry map is exchange +base")
        if not present:
            require(mem.read(entry, 8) != 0 and mem.bytes_at(entry + 0x18, 20) == bytes([0x77]) * 20,
                    "vacant entry carries the signer")
            mem.write(ROW + 8, 8, 0)
        else:
            require(mem.read(entry, 8) == 0 and mem.read(entry + 0x10, 8) == 0x4242,
                    "occupied entry carries the bucket")
        seen.append("or_default")
        cpu.regs[m.RAX] = ROW

    machine.slots[0x3be7e80] = lookup
    machine.calls.update({0x4ef4560: hash_key, 0x4eff000: find, 0x582c250: or_default})
    mem.write(m.CTX + base + 0x38, 8, 0x1111)
    mem.write(m.CTX + base + 0x40, 8, 0x2222)
    pc = 0x5484b6b + delta
    for _ in range(20000):
        if pc in (error, dispatch):
            break
        if pc not in machine.cache:
            machine.cache[pc] = m.decode(machine.read_code, pc)
        pc = machine.step(machine.cache[pc])
    else:
        raise SystemExit("FAILED: path did not terminate")
    if pc == error:
        return ("error", hex(mem.read(m.FOUT + 16, 2)), mem.read(ROW + 8, 8),
                int(mem.bytes_at(ROW + 0x30, 12) == stamp), ",".join(seen))
    row = m.decode(machine.read_code, pc)
    require(row.target == callee, f"dispatch callee {callee:#x}")
    regs = machine.regs
    require(regs[m.RSI] == m.CTX and regs[m.RDX] == m.ADDR_AT and regs[m.RCX] == action,
            "dispatch arguments: exchange, signer, action")
    return ("dispatch", hex(callee), mem.read(ROW + 8, 8),
            int(mem.bytes_at(ROW + 0x30, 12) == stamp), ",".join(seen))


def cases(machine):
    yield "entry\texpires\tcount\tcharged\tpresent\texit\tto\tafter_charge\tstamped\tcalls"
    now = m.clock_ms(m.pack_date(2026, 1), 1, 123456789, m.DEFAULT)
    for body in BODIES:
        for args in [(None, 3, 7, 1), (now, 3, 7, 1), (now + 1, 3, 7, 1), (LIMIT, 3, 7, 1),
                     (None, 0, 7, 1), (None, 1, 7, 1), (None, 41, 0, 1),
                     (None, 7, LIMIT - 1, 1), (None, LIMIT, 1, 1), (None, 3, LIMIT, 1),
                     (None, 3, 7, 0), (None, 0, 7, 0), (now - 1, 3, 7, 1)]:
            values = probe(machine, body, now, *args)
            exp = "None" if args[0] is None else args[0]
            yield "\t".join(map(str, (hex(body[0]), exp, *args[1:], *values)))


def main():
    image = m.load_image(expected=TARGET)
    print("RE-012-i11361-action-usage-charge", TARGET)
    for va in (0x54848e0, 0x54851a0, WEIGHT, 0x2a8a600, 0x2b91990):
        print("FDE", *(hex(v) for v in image.exact_fde(va)))
    relative = image.relative()
    slots = [(0x64e4f20, WEIGHT), (0x64e8f98, 0x3d38680), (0x64e8fa0, 0x37bdec0),
                         (0x64e7ee8, 0x3be7e80), (0x64e7ef0, m.WRAP), (m.GOT_A, m.SPEC_A),
                         (m.GOT_B, m.SPEC_B)]
    for slot, target in slots:
        require(relative[slot] == target, hex(slot))
        print("slot", hex(slot), "->", hex(target))

    def table(patches=None):
        machine = m.Machine(image, patches)
        for slot, target in slots:
            machine.memory.statics[slot] = target
        machine.real = {m.WRAP, m.ENTRY, m.SEARCH, m.FOLD, m.SPEC_A, m.SPEC_B, m.INSERT, WEIGHT}
        return list(cases(machine))
    # The reader side: 0x2a8a600 indexes the same map (entries +0x14e0 = base +8, length
    # +0x14e8, hash keys +0x1510/+0x1518) and returns entry +8, the row read by 0x2b91990.
    code = lambda va, n: bytes(image.blob[image.offset(va):image.offset(va) + n]).hex()
    for va, n, text in [(0x2a8a60b, 7, "mov rbx,[rdi+0x14e8]"), (0x2a8a621, 7, "mov r12,[rdi+0x14e0]"),
                        (0x2a8a683, 7, "mov rax,[rdi+0x1510]"), (0x2a8a6e0, 4, "lea rax,[rax+rax*2]"),
                        (0x2a8a6e4, 4, "shl rax,5"), (0x2a8a6eb, 4, "add rax,8"),
                        (0x2b919bd, 5, "call 0x2a8a600"), (0x2b91aec, 4, "mov rbp,[rdx+8]"),
                        (0x2b91af0, 4, "mov rcx,[rdx+0x28]")]:
        print("reader", hex(va), code(va, n), text)
    rows = table()
    text = "\n".join(rows) + "\n"
    path = HERE / "ordinary.tsv"
    if sys.argv[1:] == ["--write"]:
        path.write_text(text)
    require(path.read_text() == text, "ordinary.tsv")
    print("ordinary.tsv", len(text.splitlines()) - 1)
    # Controls: each one-byte change to the charge must change the table.
    for delta in (0, 0x8c0):
        for va, byte, what in [(0x5484ed0 + delta, 0x8B, "add [rax+8] -> mov (no accumulation)"),
                               (0x5484ee5 + delta, 0x10, "store to row +0x10 instead of +0x08"),
                               (0x5484ef6 + delta, 0x40, "stamp to row +0x40 instead of +0x30")]:
            require(image.blob[image.offset(va)] != byte, f"control {va:#x} changes a byte")
            changed = sum(a != b for a, b in zip(rows, table({va: byte})))
            require(changed > 0, f"control {va:#x} not detected")
            print("control", hex(va), f"{byte:#04x}", what, "rows changed", changed)


if __name__ == "__main__":
    main()
