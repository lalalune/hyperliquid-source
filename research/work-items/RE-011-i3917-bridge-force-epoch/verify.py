#!/usr/bin/env python3
"""RE-011 #3917: re-derive the bridge side of #115 ForceIncreaseEpoch (action arm 9) from the pinned binary.

Static only: the ELF is read and 0x2399040 is interpreted by tools/x86_115.py; nothing is executed.

1. Binding: 0x2399040 (FDE 0x2399040..0x2399249) reads the mode byte Exchange+0xb9a (0x239905a), clones the map of
   the action, and calls slot 0x64e50e8 (RELATIVE 0x36c93c0) on the store Exchange+0x3f08 with that mode in edx.
   Only on 0x1a2 (Ok) does it call slot 0x64e50f0 (RELATIVE 0x36c8780, the newest epoch of the history) on the same
   store, and only on rax == 1 does it call 0x3688f90(out, Exchange+0xc90, rdx), whose error 0x2c94f00 drops. The
   weights that 0x36c93c0 folds in 0x36c7f70 (0x36ca2b8) are rows of 0x3bcb550 (0x36c8159), which calls the stake
   rows 0x3dd9480 (0x3bcb590), which call 0x4351de0 (0x3dd95e1): the summed delegations of a validator.
2. Emulation: 0x2399040 over handler results (Ok, three refusals), newest epoch (Some, None) and round replies
   (Ok, 0x9e), with the ring and tree arms of the action map and all four mode bytes. Recorded: the result byte
   (0xe or 0xf), the copied error, whether and with which epoch the round is opened, and whether it is dropped.
3. Mutation controls: inverting each of the three branches and changing the success byte changes the table.

Without --write the table must equal oracle.tsv, which src/hl-node/src/force_epoch.rs replays on the Rust model.

    python3 research/work-items/RE-011-i3917-bridge-force-epoch/verify.py [--write]
"""

import argparse
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import HEAP_BASE, RAX, RCX, RDI, RDX, RSI, Halt, Machine, load_image  # noqa: E402

ORACLE = HERE / "oracle.tsv"
ARM, ARM_END = 0x2399040, 0x2399249
HANDLER, NEWEST, ROUND, DROP = 0x36C93C0, 0x36C8780, 0x3688F90, 0x2C94F00
CLONE_RING, CLONE_TREE = 0x24EA0D0, 0x245DEB0
HANDLER_SLOT, NEWEST_SLOT = 0x64E50E8, 0x64E50F0
OK, OPEN = 0x1A2, 0x9E
EX, PAYLOAD, OUT = HEAP_BASE + 0x10000, HEAP_BASE + 0x1000, HEAP_BASE + 0x2000
TREE_FLAG = 1 << 63
WORDS = (0x0123456789ABCDEF, 0xFEDCBA9876543210)  # payload +0x20, +0x28: forwarded, not read here
RING = (4, HEAP_BASE + 0x3000, 1, 3)  # cap, ptr, head, len of the cloned ring
TREE = (HEAP_BASE + 0x4000, 2, 5)  # root, height, len of the cloned tree

# name, arm, mode, handler (None = Ok, else tag), newest (None or epoch), round reply
CASES = [
    ("ok-some-open", "ring", 2, None, 9, OK),
    ("ok-some-open-mainnet", "ring", 3, None, 72623859790382856, OK),
    ("ok-some-already-open", "ring", 2, None, 9, OPEN),
    ("ok-none", "ring", 0, None, None, OK),
    ("ok-tree", "tree", 1, None, 10, OK),
    ("ok-tree-empty", "tree-empty", 3, None, 0, OK),
    ("err-0x9c", "ring", 2, 0x9C, 9, OK),
    ("err-0x12e", "ring", 3, 0x12E, 9, OK),
    ("err-0x9d", "tree", 2, 0x9D, 9, OK),
    ("err-0x158", "ring", 0, 0x158, None, OPEN),
]


class Failure(Exception):
    pass


def check(condition, message):
    if not condition:
        raise Failure(message)


def decode(image, start, end):
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    code = bytes(image.blob[image.offset(start):image.offset(end)])
    return {i.address: i for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(code, start)}


def direct_call(image, va, target):
    data = bytes(image.blob[image.offset(va):image.offset(va) + 5])
    check(data[0] == 0xE8, "%#x is not a direct call" % va)
    check(va + 5 + struct.unpack("<i", data[1:])[0] == target, "%#x does not call %#x" % (va, target))


def slot_call(rows, va, slot):
    insn = rows[va]
    check(bytes(insn.bytes[:2]) == b"\xff\x15", "%#x is not a RIP-relative indirect call" % va)
    check(va + insn.size + struct.unpack("<i", bytes(insn.bytes[2:6]))[0] == slot, "%#x uses another slot" % va)


def binding(image):
    rel = image.relative()
    check(rel.get(HANDLER_SLOT) == HANDLER, "slot 0x64e50e8 does not point to 0x36c93c0")
    check(rel.get(NEWEST_SLOT) == NEWEST, "slot 0x64e50f0 does not point to 0x36c8780")
    check(image.exact_fde(ARM) == (ARM, ARM_END), "0x2399040 FDE extent changed")
    rows = decode(image, ARM, ARM_END)
    expected = {
        0x239905A: ("movzx", "ebp, byte ptr [rcx + 0xb9a]"),
        0x23990CC: ("lea", "r12, [r14 + 0x3f08]"),
        0x23990FF: ("movzx", "edx, bpl"),
        0x2399110: ("mov", "rsi, r12"),
        0x2399119: ("cmp", "word ptr [rsp + 0x90], 0x1a2"),
        0x2399123: ("jne", "0x23991cd"),
        0x2399129: ("mov", "rdi, r12"),
        0x2399132: ("mov", "bpl, 0xe"),
        0x2399135: ("cmp", "rax, 1"),
        0x2399139: ("jne", "0x2399224"),
        0x239913F: ("add", "r14, 0xc90"),
        0x239914B: ("mov", "rsi, r14"),
        0x2399153: ("cmp", "word ptr [rsp + 0x20], 0x1a2"),
        0x239915A: ("je", "0x2399224"),
        0x2399221: ("mov", "bpl, 0xf"),
        0x2399224: ("mov", "byte ptr [rbx], bpl"),
    }
    for va, (mnemonic, operands) in expected.items():
        check(va in rows, "no instruction boundary at %#x" % va)
        got = (rows[va].mnemonic, rows[va].op_str)
        check(got == (mnemonic, operands), "%#x is %s %s" % ((va,) + got))
    slot_call(rows, 0x2399113, HANDLER_SLOT)
    slot_call(rows, 0x239912C, NEWEST_SLOT)
    direct_call(image, 0x239914E, ROUND)
    direct_call(image, 0x23991C6, DROP)
    # rdx (the epoch) is not written between the slot return and the round call.
    for va in sorted(rows):
        if 0x2399132 <= va < 0x239914E:
            check(not rows[va].op_str.startswith(("rdx", "edx", "dl")), "rdx written at %#x" % va)
    # The weights of 0x36c7f70: 0x3bcb550 -> 0x3dd9480 -> 0x4351de0.
    for caller, va, callee in ((0x36C93C0, 0x36CA2B8, 0x36C7F70), (0x36C7F70, 0x36C8159, 0x3BCB550),
                               (0x3BCB550, 0x3BCB590, 0x3DD9480), (0x3DD9480, 0x3DD95E1, 0x4351DE0)):
        start, end = image.fde(caller)
        check(start == caller and start <= va < end, "%#x is not inside the FDE of %#x" % (va, caller))
        direct_call(image, va, callee)
    check(image.exact_fde(0x3DD9480) == (0x3DD9480, 0x3DD99D3), "0x3dd9480 FDE extent changed")
    check(image.exact_fde(0x4351DE0) == (0x4351DE0, 0x4351F56), "0x4351de0 FDE extent changed")


def emulate(image, arm, mode, handler, newest, reply, patches=None):
    m = Machine(image, patches)
    mem = m.memory
    mem.reset()
    for slot in (HANDLER_SLOT, NEWEST_SLOT):  # the RELATIVE relocations, as the loader writes them
        mem.statics[slot] = image.relative()[slot]
    mem.put_bytes(EX, b"\0" * 0x4000)
    mem.write(EX + 0xB9A, 1, mode)
    if arm == "ring":
        mem.put_bytes(PAYLOAD, struct.pack("<4Q", 8, HEAP_BASE + 0x5000, 0, 2))
        cloned = RING
    elif arm == "tree":
        mem.put_bytes(PAYLOAD, struct.pack("<4Q", TREE_FLAG, HEAP_BASE + 0x5000, 1, 2))
        cloned = (TREE_FLAG,) + TREE
    else:
        mem.put_bytes(PAYLOAD, struct.pack("<4Q", TREE_FLAG, 0, 0, 0))
        cloned = (TREE_FLAG, 0, None, 0)
    mem.put_bytes(PAYLOAD + 0x20, struct.pack("<2Q", *WORDS))
    mem.put_bytes(OUT, b"\xee" * 0x80)
    trace = []

    def clone_ring(machine):
        check(machine.regs[RSI] == PAYLOAD, "ring clone of another map")
        machine.memory.put_bytes(machine.regs[RDI], struct.pack("<4Q", *RING))

    def clone_tree(machine):
        check((machine.regs[RSI], machine.regs[RDX]) == (HEAP_BASE + 0x5000, 1), "tree clone of another root")
        machine.memory.put_bytes(machine.regs[RDI], struct.pack("<3Q", *TREE))

    def run_handler(machine):
        r = machine.regs
        check(r[RSI] == EX + 0x3F08, "0x36c93c0 on another store")
        check(r[RDX] & 0xFF == mode, "0x36c93c0 got mode %#x" % (r[RDX] & 0xFF))
        words = struct.unpack("<6Q", machine.memory.bytes_at(r[RCX], 0x30))
        for got, want in zip(words, cloned + WORDS):
            check(want is None or got == want, "0x36c93c0 got map/words %s" % (words,))
        trace.append("handler")
        if handler is None:
            machine.memory.put_bytes(r[RDI], struct.pack("<H", OK))
        else:
            machine.memory.put_bytes(r[RDI], struct.pack("<H", handler) + bytes(range(2, 0x70)))

    def run_newest(machine):
        check(machine.regs[RDI] == EX + 0x3F08, "0x36c8780 on another store")
        trace.append("newest")
        machine.regs[RAX] = 0 if newest is None else 1
        if newest is not None:
            machine.regs[RDX] = newest
            machine.keep_rdx = True

    def run_round(machine):
        r = machine.regs
        check(r[RSI] == EX + 0xC90, "0x3688f90 on another tracker")
        trace.append("round %d" % r[RDX])
        machine.memory.put_bytes(r[RDI], struct.pack("<H", reply) + b"\x77" * 0x6E)

    def drop(machine):
        trace.append("drop %#x" % machine.memory.read(machine.regs[RDI], 2))

    m.calls = {CLONE_RING: clone_ring, CLONE_TREE: clone_tree, ROUND: run_round, DROP: drop}
    m.slots = {HANDLER: run_handler, NEWEST: run_newest}
    rax = m.run(ARM, {RDI: OUT, RSI: PAYLOAD, RDX: 0, RCX: EX})
    check(rax == OUT, "0x2399040 returned %#x" % rax)
    result = mem.read(OUT, 1)
    error = "-"
    if result == 0xF:
        copied = mem.bytes_at(OUT + 0x10, 0x70)
        check(copied[2:] == bytes(range(2, 0x70)), "error not copied whole")
        error = "%#x" % struct.unpack("<H", copied[:2])[0]
    rounds = [t.split()[1] for t in trace if t.startswith("round")]
    dropped = [t.split()[1] for t in trace if t.startswith("drop")]
    return "%#x" % result, error, ",".join(rounds) or "-", ",".join(dropped) or "-", " ".join(trace)


def table(image, patches=None):
    out = []
    for name, arm, mode, handler, newest, reply in CASES:
        result, error, rounds, dropped, trace = emulate(image, arm, mode, handler, newest, reply, patches)
        out.append("\t".join([
            name, arm, str(mode), "ok" if handler is None else "%#x" % handler,
            "none" if newest is None else str(newest), "%#x" % reply, result, error, rounds, dropped, trace]))
    header = "case\tarm\tmode\thandler\tnewest\treply\tresult\terror\tround\tdropped\ttrace\n"
    return header + "\n".join(out) + "\n"


def mutants(image):
    rows = decode(image, ARM, ARM_END)
    out = {}
    for va in (0x2399123, 0x2399139, 0x239915A):  # jcc: flip the condition bit
        data = bytes(rows[va].bytes)
        at = va + (1 if data[0] == 0x0F else 0)
        out["invert-%#x" % va] = {at: image.blob[image.offset(at)] ^ 1}
    va = 0x2399132  # mov bpl, 0xe: the success byte
    out["success-byte-%#x" % va] = {va + rows[va].size - 1: 0x0D}
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    binding(image)
    derived = table(image)
    for line in derived.splitlines()[1:]:
        c = line.split("\t")
        ok, newest, reply = c[3] == "ok", c[4], c[5]
        want_result = "0xe" if ok else "0xf"
        want_error = "-" if ok else c[3]
        want_round = newest if ok and newest != "none" else "-"
        want_drop = reply if want_round != "-" and reply != "0x1a2" else "-"
        check((c[6], c[7], c[8], c[9]) == (want_result, want_error, want_round, want_drop),
              "%s: %s, model says %s" % (c[0], c[6:10], (want_result, want_error, want_round, want_drop)))
    if args.write:
        ORACLE.write_text(derived)
    else:
        check(ORACLE.read_text() == derived, "oracle.tsv differs from the derived table")
    print("binding ok: 0x239905a mode=[Exchange+0xb9a] -> 0x2399113 [0x64e50e8]=0x36c93c0(Exchange+0x3f08)"
          " -> 0x1a2 -> 0x239912c [0x64e50f0]=0x36c8780 -> rax==1 -> 0x239914e 0x3688f90(Exchange+0xc90, rdx)")
    print("weights ok: 0x36ca2b8 -> 0x36c7f70; 0x36c8159 -> 0x3bcb550; 0x3bcb590 -> 0x3dd9480; 0x3dd95e1 -> 0x4351de0")
    print("emulated 0x2399040 on %d cases: %d succeed, %d open a round, %d drop its error" % (
        len(CASES), derived.count("\t0xe\t"), sum(1 for l in derived.splitlines()[1:] if l.split("\t")[8] != "-"),
        sum(1 for l in derived.splitlines()[1:] if l.split("\t")[9] != "-")))
    killed = 0
    for name, patch in mutants(image).items():
        try:
            mutant = table(image, patch)
        except (Halt, Failure) as error:
            mutant = "halted: %s" % error
        check(mutant != derived, "mutant %s survives" % name)
        killed += 1
        print("mutant %s killed" % name)
    print("%d/%d mutants killed" % (killed, len(mutants(image))))
    print("oracle.tsv %s" % ("written" if args.write else "matches"))


if __name__ == "__main__":
    try:
        main()
    except (Failure, Halt) as error:
        sys.exit("FAIL: %s" % error)
