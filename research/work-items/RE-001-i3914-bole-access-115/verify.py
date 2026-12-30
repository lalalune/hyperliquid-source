"""RE-001 #3914. Interpret two BOLE checks in Linux x86-64 #115 as data."""
import argparse
import itertools
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import x86_115 as cpu

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ACCESS, SIMULATE = 0x451D1C0, 0x55DEFD0
TREE, RING = 0x35BF460, 0x4556410
STATE = cpu.HEAP_BASE
CONTEXT, ROW = STATE + 0x1000, STATE + 0x2000


def require(test, detail):
    if not test:
        raise cpu.EvidenceError(str(detail))


class Proceed(Exception):
    """The gate passed. Do not interpret the subsequent simulation."""


class GateMachine(cpu.Machine):
    def step(self, row):
        if row.va == 0x55DF078:
            raise Proceed
        return super().step(row)


def machine(image, patches, lookup):
    m = GateMachine(image, patches)
    m.real = {TREE, RING}
    # Only the first pointer is the Exchange. Other references are readable
    # zero fixtures for inputs saved by the simulation prologue.
    m.memory.put_bytes(CONTEXT, struct.pack("<6Q", STATE,
                       *(CONTEXT + i * 256 for i in range(1, 6))))
    m.memory.write(ROW + (0x798 if lookup == TREE else 0), 8, 42)
    return m


def interpret(m, lookup, op, flags, amount):
    mem = m.memory
    mem.put_bytes(STATE + 0x7BA, bytes((flags >> n) & 1 for n in range(4)))
    count = int(amount >= 0)
    capacity = 1 << 63 if lookup == TREE else 1
    mem.put_bytes(STATE + 0x6C8, struct.pack("<4Q", capacity, ROW, 0, count))
    if lookup == TREE:
        mem.write(ROW + 0x7F2, 2, count)
    mem.write(ROW + (0x48 if lookup == TREE else 0x50), 8, max(amount, 0))
    m.seen.clear()
    status = m.run(ACCESS, {cpu.RDI: CONTEXT + 256, cpu.RSI: op, cpu.RDX: 0,
                            cpu.RCX: 42, cpu.R8: STATE + 0x670}) & 255
    searches = m.seen & {RING, TREE}
    require(searches <= {lookup}, searches)
    m.seen.clear()
    try:
        result = m.run(SIMULATE, {cpu.RDI: CONTEXT, cpu.RSI: op})
    except Proceed:
        passed = 1
    else:
        require(result == 0 and 0x55E12E6 in m.seen, "unexpected denial exit")
        passed = 0
    require(not (m.seen & {TREE, RING}), "simulation gate read the map")
    return status, int(bool(searches)), passed


def vectors(image, patches=None):
    machines = [(machine(image, patches, lookup), lookup) for lookup in (TREE, RING)]
    rows = []
    for inputs in itertools.product(range(4), range(16), (-1, 0, 1, 2**64 - 1)):
        tree, ring = (interpret(m, lookup, *inputs) for m, lookup in machines)
        require(tree == ring, (inputs, tree, ring))
        rows.append(inputs + tree)
    return rows


def user_state_jumps(image):
    # This selector is a distinct input, not assumed to use the access tags.
    table = 0x60920C
    targets = (0x2BB8E9D, 0x2BB7BCC, 0x2BB8EAD, 0x2BB8EEF)
    offsets = struct.unpack_from("<4i", image.blob, image.offset(table))
    require(tuple(table + x for x in offsets) == targets, hex(table))
    start, end = image.exact_fde(0x2BB7270)
    require(end - start == 9763 and all(start <= t < end for t in targets), hex(start))
    print("user state table", hex(table), *map(hex, targets), flush=True)
    for entry in (0x2BB80A8, 0x2BB81D0, 0x2BB8779, 0x2BB8801, 0x2BB8BF6, 0x2BB8E89):
        for index, target in enumerate(targets):
            m = cpu.Machine(image)
            m.regs[cpu.RDX] = CONTEXT
            m.regs[cpu.RSP] = cpu.STACK_TOP - 0x1000
            m.memory.write(CONTEXT + 0x59, 1, index)
            # Isolate the selector spill and each consumer. Do not presume
            # that all four selectors reach every consumer in the parent.
            pc = 0x2BB7362
            for _ in range(2):
                pc = m.step(cpu.decode(m.read_code, pc))
            require(pc == 0x2BB736A, "bad spill end")
            m.regs[cpu.RAX] = cpu.POISON
            pc = entry
            for _ in range(4):
                pc = m.step(cpu.decode(m.read_code, pc))
            jump = cpu.decode(m.read_code, pc)
            require(jump.op == "jmpi" and m.step(jump) == target, (hex(pc), index))
        print("checked 4 selectors at", hex(pc), flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = cpu.load_image(expected=DIGEST)
    print("Linux x86-64 node #115", DIGEST, flush=True)
    for start, end in ((ACCESS, 0x451D2FE), (SIMULATE, 0x55E16CA)):
        require(image.exact_fde(start) == (start, end), hex(start))
        print("FDE", hex(start), hex(end), end - start, flush=True)
    for va, expected in (
        (0x7D36F8, (0x451D1D8, 0x451D211, 0x451D1EA, 0x451D1F8)),
        (0x927AF8, (0x55DF06B, 0x55DF061, 0x55DF061, 0x55DF06B)),
    ):
        offsets = struct.unpack_from("<4i", image.blob, image.offset(va))
        targets = tuple(va + offset for offset in offsets)
        require(targets == expected, hex(va))
        print("jump table", hex(va), *map(hex, targets), flush=True)

    user_state_jumps(image)
    reference = vectors(image)
    for va, old, new in (
        (0x55DF064, 0x75, 0x74), (0x55DF073, 0x85, 0x84),
        (0x451D1E7, 0x74, 0x75), (0x451D24C, 5, 4), (0x451D2DD, 0x48, 0x40),
    ):
        require(image.blob[image.offset(va)] == old, hex(va))
        altered = vectors(image, {va: new})
        changed = sum(a != b for a, b in zip(reference, altered, strict=True))
        require(changed, ("undetected patch", hex(va)))
        print("decoder patch", hex(va), hex(old), "->", hex(new), "changed", changed, flush=True)

    output = "operation\tflags\tliquidity\tstatus\tlookup\tsimulate\n"
    output += "".join("\t".join(map(str, row)) + "\n" for row in reference)
    path = HERE / "vectors.tsv"
    if args.write:
        path.write_text(output)
    require(path.read_bytes() == output.encode(), "stale vectors.tsv")
    print(len(reference), "vectors agree for both layouts", flush=True)


if __name__ == "__main__":
    main()
