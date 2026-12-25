#!/usr/bin/env python3
"""RE-011 #3917: where #115 settles the statistics of bridge deposits in a block, and which user counter it lowers.

Static only. The pinned ELF is read and interpreted by tools/x86_115.py; it is never executed.

1. Control flow of both begin-block functions, 0x54b66b0 and 0x54a9c70: every path from the entry to the return runs
   the call of the statistics step.
2. The instructions that prepare that call, the call and the whole step run on one exchange image, whose Bridge2 state
   the vote handlers of #115 filled. oracle.tsv has the queue and the counter of one user row before and after.
3. 0x2a8a600, which finds the row for `userRateLimit`, runs on the image that the step left. The word that the caller
   0x2b91990 reads at +0x08 of the row is the counter that the step lowered.

    python3 research/work-items/RE-011-i3917-bridge-settle-in-begin-block/verify.py [--write]
"""

import argparse
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))


def load(name, packet):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / packet / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


Q = load("state_bytes", "RE-011-i3917-bridge-state-bytes-sequence")
V, J = Q.V, Q.J

from x86_115 import (  # noqa: E402
    HEAP_BASE, MASK, R15, RAX, RBX, RDI, RSI, SIGN, Halt, decode, load_image)

SETTLE = {0x54B66B0: 0x54C03D3, 0x54A9C70: 0x54B3E09}
# (first instruction of the fragment, instruction after the call, exchange offset of the user map, register with the
# exchange, stack slot of the exchange, stack slot of the time, distance of all offsets from those of the first body)
BODIES = ((0x54C0390, 0x54C03D8, 0x968, R15, 0x18, 0x1B8, 0), (0x54B3DC6, 0x54B3E0E, 0x14D8, RBX, 0x18, 0x210, 0xB70))
FIND_ROW, ROW_READ = 0x2A8A600, 0x2B91AEC
BRIDGE_AT, MEMBERS_AT = 0xBA0, 0xDB8
ONCE = 0x64E71A8
U64 = MASK[8]


def code(image, start, end):
    """Every instruction from `start` up to `end`, in order."""
    def read(va, count):
        offset = image.offset(va)
        return image.blob[offset:offset + count]
    out, va = {}, start
    while va < end:
        out[va] = row = decode(read, va)
        va = row.next
    return out


def signed32(image, va):
    offset = image.offset(va)
    return struct.unpack("<i", image.blob[offset:offset + 4])[0]


def flow(image, start, end, call):
    """(returns reachable, returns reachable without `call`, resolved tables), by disassembly from the entry."""
    import capstone
    engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    engine.detail = True
    offset = image.offset(start)
    ins = {i.address: i for i in engine.disasm(image.blob[offset:offset + end - start], start)}
    tables = {}

    def targets(at):
        # The loop loads the table once, up to 0x140 bytes before its two copies of the jump. r12b is at most 3.
        for va in sorted((a for a in ins if at - 0x200 < a < at), reverse=True):
            i = ins[va]
            if i.mnemonic == "lea" and i.operands[1].mem.base == capstone.x86.X86_REG_RIP and \
                    any(str(ins[b].op_str).endswith("dword ptr [%s + 4*rcx]" % i.reg_name(i.operands[0].reg))
                        or "[%s + rcx*4]" % i.reg_name(i.operands[0].reg) in ins[b].op_str
                        for b in range(at - 0x20, at) if b in ins):
                base = va + i.size + i.operands[1].mem.disp
                tables[at] = base
                return [base + signed32(image, base + 4 * k) for k in range(4)]
        raise V.Failure("unresolved jump at %#x" % at)

    def reach(blocked):
        seen, queue = set(), [start]
        while queue:
            at = queue.pop()
            if at in seen or at == blocked:
                continue
            if at not in ins:
                raise V.Failure("flow leaves the function at %#x" % at)
            seen.add(at)
            i = ins[at]
            if i.mnemonic in ("ret", "ud2", "int3"):
                continue
            if i.mnemonic == "jmp":
                queue += [i.operands[0].imm] if i.operands[0].type == capstone.x86.X86_OP_IMM else targets(at)
                continue
            if i.mnemonic == "call" and i.address + i.size not in ins:
                continue                                     # a call that never returns ends the function
            queue.append(at + i.size)
            if i.mnemonic.startswith("j"):
                queue.append(i.operands[0].imm)
        return {a for a in seen if ins[a].mnemonic == "ret"}
    return reach(None), reach(call), tables


class Block(Q.Native):
    """An exchange with Bridge2, the member set and the user map at the places of #115. Offsets that are the same in
    both bodies up to 0xb70 share one image."""

    def __init__(self, image, relative, body, members, weight, delay, patches=None):
        self.start, self.after, self.table, self.reg, self.slot, self.time, shift = BODIES[body]
        patches = dict(patches or {})
        patches[self.after] = 0xC3                            # return where the call returned
        super().__init__(image, relative, Q.PLAIN, 7, members, body ^ 1, patches)
        self.exchange = V.BRIDGE - BRIDGE_AT - shift
        self.set_of = self.exchange + MEMBERS_AT + shift
        self.map = self.exchange + self.table
        if not HEAP_BASE <= self.map < self.map + 0x50 <= V.BRIDGE:
            raise V.Failure("the user map does not fit before Bridge2")
        mem = self.mem
        mem.put_bytes(self.map, bytes(0x50))
        mem.put_bytes(self.map, struct.pack("<QQQ", 1, Q.USER_ROW, 0 if weight is None else 1))
        for at in range(0, 0x60, 8):                          # every other word of the row must stay
            mem.write(Q.USER_ROW + at, 8, 0x5A5A000000000000 + at)
        mem.write(Q.USER_ROW + 0x10, 8, weight or 0)
        mem.put_bytes(Q.USER_ROW + 0x48, V.address(34))
        mem.write(V.BRIDGE + 0x1C0, 8, Q.f64(delay))
        self.set_members(members)
        mem.statics[ONCE] = V.OUT + 0x80
        self.settled = False

    def settle(self, now):
        mem, frame = self.mem, [0] * 0x60
        mem.put_bytes(self.set_of, mem.bytes_at(V.MEMBERS, 24))
        packed = struct.pack("<iII", *now) + bytes(4)
        first, second = struct.unpack("<QQ", packed)
        for slot, value in ((self.slot, self.exchange), (self.time, first), (self.time + 8, second)):
            frame[slot // 8 - 1] = value
        # 0x54b3dc6 loads the exchange from the stack, 0x54c0390 too; both leave it in a register.
        before = mem.bytes_at(Q.USER_ROW, 0x60)
        self.m.run(self.start, {self.reg: self.exchange}, stack=frame)
        after = mem.bytes_at(Q.USER_ROW, 0x60)
        if before[:0x10] + before[0x18:] != after[:0x10] + after[0x18:]:
            raise V.Failure("the step changed another word of the user row")
        return struct.unpack_from("<Q", after, 0x10)[0]

    def reader(self):
        """The row pointer of 0x2a8a600, for the body whose map it reads."""
        self.mem.put_bytes(V.OUT + 0x80, bytes(0x60))
        self.mem.put_bytes(V.VOTER, V.address(34))
        return self.m.run(FIND_ROW, {RDI: self.exchange, RSI: V.VOTER})


# Members 33, 34 and 35, and the row is that of member 34.
ROLES = {"voted": ((33, 34, 35), "M34 M33 V1 V2 V3"), "missed": ((33, 34, 35), "M35 M33 V1 V2 V3"),
         "left": ((33, 35), "M34 M33 V1 V2 V3"), "open": ((33, 34, 35), "M34 V1")}
COLUMNS = ("body", "role", "delay", "after_ms", "weight", "queued", "votes", "counted", "weight_after")


WEIGHTS = (None, 0, 1, 2, 3, 300, SIGN[8], U64)


def rows(image, relative, patches=None, bodies=(0, 1), read=None, weights=WEIGHTS):
    out = []
    finished = Q.at(19, 86399, 750_000_000)
    for body in bodies:
        for role, (members, voters) in ROLES.items():
            for delay, after_ms in ((0.0, 0), (0.5, 0), (0.5, 499), (0.5, 500), (60.0, 60_001)):
                for weight in weights:
                    block = Block(image, relative, body, (33, 34, 35), weight, delay, patches)
                    for step in Q.votes(voters, time=finished):
                        if block.run_step(step).startswith("0x"):
                            raise V.Failure("a vote was refused")
                    block.set_members(members)
                    seconds, millis = divmod(86399_750 + after_ms, 1000)
                    now = Q.at(19 + seconds // 86400, seconds % 86400, millis * 1_000_000)
                    left = block.settle(now)
                    queued = block.mem.read(V.BRIDGE + 0x78, 8)
                    votes = block.mem.read(V.BRIDGE + 0x48, 8)
                    counted = block.mem.read(V.BRIDGE + 0x198, 8)
                    out.append("\t".join(map(str, (
                        body, role, delay, after_ms, "-" if weight is None else weight, queued, votes, counted,
                        "-" if weight is None else left))))
                    if read is not None and body == 1:
                        found = block.reader()
                        if weight is None:
                            read.add("no row")
                        else:
                            if found != Q.USER_ROW + 8 or block.mem.read(found + 8, 8) != left:
                                raise V.Failure("the reader takes another word")
                            read.add("row +0x08")
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    options = parser.parse_args()
    image = load_image()
    relative = image.relative()
    for start, call in SETTLE.items():
        end = image.fde(start)[1]
        returns, without, tables = flow(image, start, end, call)
        print("%#x..%#x: returns %s, without the call at %#x %s, jump tables %s" % (
            start, end, [hex(a) for a in returns], call, [hex(a) for a in without],
            ["%#x at %#x" % row for row in sorted(tables.items())]))
        if len(returns) != 1 or without:
            raise V.Failure("a path avoids the step")
    read = set()
    table = rows(image, relative, read=read)
    if read != {"row +0x08", "no row"}:
        raise V.Failure("reader not run")
    row = code(image, ROW_READ, ROW_READ + 4)[ROW_READ]
    print("0x2a8a600 finds the same row in %d images; 0x2b91aec is %s" % (
        len(table) // 2, image.blob[image.offset(ROW_READ):image.offset(ROW_READ) + 4].hex()))
    if row.op != "mov":
        raise V.Failure("the caller of the reader changed")
    first = [line[2:] for line in table if line[0] == "0"]
    if first != [line[2:] for line in table if line[0] == "1"]:
        raise V.Failure("the two bodies differ")
    text = "\n".join(["\t".join(COLUMNS[1:])] + first) + "\n"
    path = HERE / "oracle.tsv"
    if options.write:
        path.write_text(text)
    elif path.read_text() != text:
        raise V.Failure("oracle.tsv differs")
    print("%d rows, the same in both bodies" % len(first))
    # One byte each. The first passes rsi and not the exchange as the owner of the user map.
    controls = {"exchange": (0x54C03D2, 0xF1), "amount": (0x5AFF9E5, 3), "counter": (0x5AFF9E1, 0x18),
                "member set": (0x54C0398, 0xB0), "Bridge2": (0x54C03A7, 0xA8)}
    plain = [line for line in first if line.split("\t")[3] == "3"]
    for name, (va, value) in controls.items():
        old = image.blob[image.offset(va)]
        try:
            changed = [line[2:] for line in rows(image, relative, {va: value}, (0,), weights=(3,))] != plain
        except (Halt, V.Failure) as error:
            changed = "stopped: %s" % error
        print("control %#x %02x->%02x (%s): %s" % (va, old, value, name, changed))
        if not changed:
            raise V.Failure("control not detected")


if __name__ == "__main__":
    main()
