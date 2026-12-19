#!/usr/bin/env python3
"""RE-011 #3917: re-derive the begin-block signature round of node #115 from the pinned binary.

Static only: the ELF is read and 0x36c8780 is interpreted by tools/x86_115.py; nothing is executed.

1. Binding: in 0x2bdf8f0 (FDE 0x2bdf8f0..0x2beafa1) the publisher 0x36cab90 is followed, when it returns true, by the
   slot 0x64e50f0 (RELATIVE addend 0x36c8780) on the store Exchange+0x3f08. On rax == 1 its rdx goes untouched to
   0x3688f90(out, Exchange+0xc90, rdx). A result other than 0x1a2 is dropped by 0x2c94f00 and the block goes on.
   Exchange+0xc90 is Bridge2 (Exchange+0xba0, passed as rsi to slot 0x64e6d50 -> 0x44d69f0 at 0x296e1b9 and
   0x2c1f231) plus 0xf0, the validator-set signature tracker that 0x44d69f0 also uses (0x44d6f25).
2. Emulation: 0x36c8780 (FDE 0x36c8780..0x36c8a05) over the history L1Map at store+0: the ring arm (cap, ptr, head,
   len; 0x38-byte rows, u64 key first) with and without wrap, and the tree arm (word 0 = 1 << 63) with the B-tree
   iterator 0x37c6220 stubbed. The result is (rax, rdx) = (1, largest key) or rax = 0 when the map is empty.
3. Mutation controls: flipping each key comparison (ja -> jb) and the Some tag store changes the derived table.

Without --write the table must equal oracle.tsv, which src/hl-node/src/l1_validators.rs replays on the Rust model.

    python3 research/work-items/RE-011-i3917-bridge-begin-block-round/verify.py [--write]
"""

import argparse
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import HEAP_BASE, RDI, RDX, Halt, Machine, load_image  # noqa: E402

ORACLE = HERE / "oracle.tsv"
CALLER, NEWEST, ITER, PUBLISH, ROUND, DROP = 0x2BDF8F0, 0x36C8780, 0x37C6220, 0x36CAB90, 0x3688F90, 0x2C94F00
SLOT, SIGN_SLOT, SIGN = 0x64E50F0, 0x64E6D50, 0x44D69F0
STORE, ROWS = HEAP_BASE + 0x1000, HEAP_BASE + 0x2000
TREE_FLAG = 1 << 63
MAX = (1 << 64) - 1

# name, arm, logical keys in iteration order, ring capacity and head (ring arm only)
CASES = [
    ("ring-empty", "ring", [], 4, 0),
    ("ring-empty-nonzero-head", "ring", [], 4, 3),
    ("ring-one", "ring", [182], 1, 0),
    ("ring-sorted", "ring", [182, 185, 191], 4, 0),
    ("ring-wrapped", "ring", [10, 11, 12], 4, 3),
    ("ring-wrapped-full", "ring", [5, 6, 7, 8], 4, 2),
    ("ring-head-at-end-no-wrap", "ring", [40, 41], 4, 2),
    ("ring-zero-and-max", "ring", [0, MAX], 2, 0),
    ("ring-epoch-zero", "ring", [0], 2, 1),
    ("tree-empty", "tree", [], 0, 0),
    ("tree-one", "tree", [7], 0, 0),
    ("tree-sorted", "tree", [3, 8, 1000], 0, 0),
    # Controls only: an L1Map yields keys in order, so these never occur. They show the body takes the largest
    # key under an unsigned compare rather than the last row.
    ("ring-control-unsorted", "ring", [9, 3, 5], 4, 1),
    ("ring-control-unsigned", "ring", [MAX, 1], 2, 0),
    ("ring-control-wrapped-unsorted", "ring", [1, 9, 2], 4, 3),
    ("tree-control-unsorted", "tree", [8, 2, 4], 0, 0),
]

MUTANTS = {  # address of a jcc to retarget as its inverse, or of the Some tag immediate
    "ja-0x36c8910": (0x36C8910, 0x72),
    "ja-0x36c8955": (0x36C8955, 0x72),
    "ja-0x36c89d3": (0x36C89D3, 0x72),
    "some-tag-0x36c89e4": (0x36C89E5, 0x00),
}


class Failure(Exception):
    pass


class Row:
    def __init__(self, va, data, next_va, target):
        self.va, self.data, self.next, self.target = va, data, next_va, target


def check(condition, message):
    if not condition:
        raise Failure(message)


def binding(image):
    check(image.relative().get(SLOT) == NEWEST, "slot 0x64e50f0 does not point to 0x36c8780")
    check(image.relative().get(SIGN_SLOT) == SIGN, "slot 0x64e6d50 does not point to 0x44d69f0")
    check(image.exact_fde(NEWEST) == (NEWEST, 0x36C8A05), "0x36c8780 FDE extent changed")
    check(image.exact_fde(CALLER) == (CALLER, 0x2BEAFA1), "0x2bdf8f0 FDE extent changed")
    # Linear decode of the head of 0x2bdf8f0, up to the join at 0x2bdfa26 (capstone).
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    head = bytes(image.blob[image.offset(CALLER):image.offset(0x2BDFA26)])
    rows = {}
    for insn in Cs(CS_ARCH_X86, CS_MODE_64).disasm(head, CALLER):
        target = None
        if insn.mnemonic in ("call", "je", "jne", "jmp") and insn.op_str.startswith("0x"):
            target = int(insn.op_str, 16)
        rows[insn.address] = Row(insn.address, bytes(insn.bytes), insn.address + insn.size, target)
    check(max(rows) + len(rows[max(rows)].data) == 0x2BDFA26, "head of 0x2bdf8f0 does not decode to 0x2bdfa26")

    def text(va):
        return rows[va].data.hex()

    expected = [
        (0x2BDF938, "498d9e083f0000"),         # lea rbx, [r14+0x3f08]       the validator store
        (0x2BDF950, "498b8e683f0000"),         # mov rcx, [r14+0x3f68]       store+0x60, next epoch
        (0x2BDF967, None),                     # call 0x36cab90
        (0x2BDF96C, "84c0"),                   # test al, al
        (0x2BDF974, "4889df"),                 # mov rdi, rbx
        (0x2BDF977, None),                     # call [0x64e50f0]
        (0x2BDF97D, "4883f801"),               # cmp rax, 1
        (0x2BDF987, "498db6900c0000"),  # lea rsi, [r14+0xc90]
        (0x2BDF98E, "488dbc2430010000"),       # lea rdi, [rsp+0x130]
        (0x2BDF996, None),                     # call 0x3688f90
        (0x2BDF99B, "6681bc2430010000a201"),  # cmp word [rsp+0x130], 0x1a2
        (0x2BDFA1C, None),                     # call 0x2c94f00
    ]
    for va, raw in expected:
        check(va in rows, "no instruction boundary at %#x" % va)
        if raw is not None:
            check(text(va) == raw, "bytes at %#x are %s, expected %s" % (va, text(va), raw))
    check(rows[0x2BDF967].target == PUBLISH, "0x2bdf967 does not call 0x36cab90")
    check(rows[0x2BDF996].target == ROUND, "0x2bdf996 does not call 0x3688f90")
    check(rows[0x2BDFA1C].target == DROP, "0x2bdfa1c does not call 0x2c94f00")
    slot_call = rows[0x2BDF977]
    check(slot_call.data[:2] == b"\xff\x15", "0x2bdf977 is not a RIP-relative indirect call")
    check(slot_call.next + struct.unpack("<i", slot_call.data[2:6])[0] == SLOT, "0x2bdf977 uses another slot")
    # Branches: publish false and None both skip to 0x2bdfa26; 0x1a2 skips the drop.
    check(rows[0x2BDF96E].target == 0x2BDFA26 and rows[0x2BDF981].target == 0x2BDFA26, "skip targets changed")
    check(rows[0x2BDF9A5].target == 0x2BDFA21, "0x1a2 does not skip the drop")
    # rdx (the epoch) is not written between the slot return and the round call.
    for va in sorted(rows):
        if 0x2BDF97D <= va < 0x2BDF996:
            check("rdx" not in disasm_dest(rows[va]), "rdx written at %#x" % va)
    # 0x44d69f0's callers pass Bridge2 = Exchange+0xba0 in rsi; 0x44d69f0 addresses its tracker at +0xf0.
    for va, raw in ((0x296E1B9, "498db6a00b0000"), (0x2C1F231, "498db7a00b0000")):
        got = bytes(image.blob[image.offset(va):image.offset(va) + 7]).hex()
        check(got == raw, "caller bytes at %#x are %s" % (va, got))
    got = bytes(image.blob[image.offset(0x44D6F25):image.offset(0x44D6F25) + 7]).hex()
    check(got == "4981c7f0000000", "0x44d6f25 bytes are %s" % got)
    got = bytes(image.blob[image.offset(ROUND + 0xF):image.offset(ROUND + 0xF) + 4]).hex()
    check(got == "4883c618", "0x3688f9f bytes are %s" % got)


def disasm_dest(row):
    """The registers an instruction between the slot call and the round call may write (checked by encoding)."""
    data = row.data
    # Only the four instructions present there are allowed: cmp rax,1 / jne / lea rsi / lea rdi.
    known = {"4883f801": "", "498db6900c0000": "rsi", "488dbc2430010000": "rdi"}
    if data.hex() in known:
        return known[data.hex()]
    if data[:2] == b"\x0f\x85":
        return ""
    return "rdx?"


def emulate(image, arm, keys, cap, head, patches=None):
    m = Machine(image, patches)
    mem = m.memory
    mem.reset()
    for index in range(len(keys) + 8):
        mem.put_bytes(ROWS + 0x38 * index, bytes([0xC0 + index % 0x30]) * 0x38)
    if arm == "ring":
        for position, key in enumerate(keys):
            mem.write(ROWS + 0x38 * ((head + position) % cap), 8, key)
        mem.put_bytes(STORE, struct.pack("<QQQQ", cap, ROWS, head, len(keys)))
        calls = []

        def iterator(machine):
            raise Halt("the ring arm called the tree iterator")
    else:
        root = ROWS if keys else 0
        mem.put_bytes(STORE, struct.pack("<QQQQ", TREE_FLAG, root, 1 if keys else 0, len(keys)))
        for position, key in enumerate(keys):
            mem.write(ROWS + 0x38 * position, 8, key)
        calls = []

        def iterator(machine):
            state = machine.memory.read(machine.regs[RDI], 8)
            check(state == (1 if root else 0), "tree iterator built with tag %d" % state)
            position = len(calls)
            calls.append(position)
            machine.regs[0] = ROWS + 0x38 * position if position < len(keys) else 0
    m.calls[ITER] = iterator
    m.regs[RDX] = 0
    rax = m.run(NEWEST, {RDI: STORE})
    if rax == 1:
        return "some", m.regs[RDX]
    check(rax == 0, "0x36c8780 returned tag %#x" % rax)
    return "none", None


def table(image, patches=None):
    out = []
    for name, arm, keys, cap, head in CASES:
        tag, value = emulate(image, arm, keys, cap, head, patches)
        out.append("\t".join([name, arm, ",".join(map(str, keys)) or "-", tag, "-" if value is None else str(value)]))
    return "case\tarm\tkeys\tresult\tepoch\n" + "\n".join(out) + "\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    binding(image)
    derived = table(image)
    for name, arm, keys, cap, head in CASES:
        row = next(r for r in derived.splitlines() if r.startswith(name + "\t")).split("\t")
        want = ("none", "-") if not keys else ("some", str(max(keys)))
        check((row[3], row[4]) == want, "%s: %s, model says %s" % (name, row[3:], want))
    if args.write:
        ORACLE.write_text(derived)
    else:
        check(ORACLE.read_text() == derived, "oracle.tsv differs from the derived table")
    print("binding ok: 0x2bdf967 publish -> 0x2bdf977 [0x64e50f0]=0x36c8780 -> rdx -> 0x2bdf996 0x3688f90(Exchange+0xc90)")
    print("emulated 0x36c8780 on %d histories: %d some, %d none" % (
        len(CASES), derived.count("\tsome\t"), derived.count("\tnone\t")))
    killed = 0
    for name, (va, byte) in MUTANTS.items():
        try:
            mutant = table(image, {va: byte})
        except (Halt, Failure) as error:
            mutant = "halted: %s" % error
        check(mutant != derived, "mutant %s survives" % name)
        killed += 1
        print("mutant %s killed" % name)
    print("%d/%d mutants killed" % (killed, len(MUTANTS)))
    print("oracle.tsv %s" % ("written" if args.write else "matches"))


if __name__ == "__main__":
    try:
        main()
    except (Failure, Halt) as error:
        sys.exit("FAIL: %s" % error)
