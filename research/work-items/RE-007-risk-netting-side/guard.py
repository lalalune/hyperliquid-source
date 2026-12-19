"""Check both residual writes and the no-opening exits of 0x448bc30."""
from itertools import product

from payment import bodies, paths, MOVE, decode, need, elf
from price import block


def guards(x, y):
    block(x, 0x3f5, 0x429, "test r14, r14", "je 0x4f2", "test r15, r15", "je 0x5a9",
          "mov rcx, r14", "mov rbx, r15", "test rbx, rbx", "setg al", "test rcx, rcx",
          "setle r10b", "mov r15d, 1", "cmp r10b, al", "je 0x4f2")
    block(x, 0x947, 0x955, "test r14, r14", "jne 0x3fe", "jmp 0x4f2")
    block(x, 0x5a9, 0x5b3, "xor ebx, ebx", "mov rcx, r14", "jmp 0x429")
    block(y, 0x3ef, 0x419, "test rbx, rbx", "je 0x8c2", "test rcx, rcx", "setg al",
          "test rbx, rbx", "setg r10b", "xor ebp, ebp", "test rcx, rcx", "je 0x4e6",
          "xor al, r10b", "jne 0x4e6")
    block(y, 0x8b9, 0x8c9, "test rbx, rbx", "jne 0x3f8", "test rcx, rcx", "je 0x8e8",
          "xor ebx, ebx")
    block(y, 0x8e8, 0x8f4, "mov bpl, 1", "cmp r8, r9", "jl 0x4ef")
    block(y, 0x419, 0x42a, "mov r14, qword ptr [rsp + 0x80]", "test rcx, rcx", "jle 0x8da")
    block(x, 0x4f2, 0x4f7, "cmp r8, r9", "jge 0x51e")
    block(y, 0x4e6, 0x4ef, "cmp r8, r9", "jge 0x8f4")


def partition(size, delta):
    # R15D receives one only after the two zero tests. EBP is
    # cleared only on #115's nonzero-size edge.
    if not delta:
        obj = ("floor", size == 0)
    elif not size:
        obj = ("open", None)
    elif (delta <= 0) == (size > 0):
        obj = ("floor", False)
    else:
        obj = ("open", None)
    if not size:
        native = ("open", None) if delta else ("floor", True)
    elif not delta or ((delta > 0) ^ (size > 0)):
        native = ("floor", False)
    else:
        native = ("open", None)
    need(obj == native, (size, delta))
    return obj


def main():
    x, y = bodies()
    print("RE-007 #3916 node #115", elf.TARGET_SHA256)
    print(hex(MOVE), "unmatched", len(x), len(y), elf.sha(x), elf.sha(y))
    ops = decode(x), decode(y)
    guards(*ops)
    (left, xs), (right, ys) = [paths(code, i, residual=True) for i, code in enumerate(ops)]
    count = 0
    for (a, out, rot), (b, expect, via) in zip(left, right, strict=True):
        need(len(a) == 2 and a == b and out == expect, "residual")
        flags = tuple(choice for _, choice in a)
        print("overflows", flags, "sites", [hex(e[1]) for e in out if e[0]=="report"],
              "last store", hex(rot[-1]), hex(MOVE+via[-1]))
        count += 1
    need(count == 4, "two JO")
    for code, seen in zip(ops, (xs,ys)):
        print("residual instructions", len(seen), "bytes", sum(code[a].size for a in seen))
    for s, d in product((-1, 0, 1), repeat=2):
        print("signs", s, d, *partition(s, d))
    for fold in (False, True):
        (left, _), (right, _) = [paths(code, i, fold=fold) for i,code in enumerate(ops)]
        count = 0
        for (a, out, _), (b, expect, _) in zip(left, right, strict=True):
            need((a, out) == (b, expect), "floor")
            need((("row", 8, 8, 0) in out) == fold, "fold clears accumulator")
            count += 1
        need(count == (10 if fold else 5), "shortfall and fold alternatives")
        print("floor paths", count, "fold", fold)
    for off, bit in ((0x3d1, 0x28), (0x3e0, 0x28), (0x849, 8), (0x85d, 0x28), (0x8b8, 8)):
        bad = bytearray(y)
        bad[off] ^= bit
        changed = decode(bad)
        need(changed.keys() == ops[1].keys(), "mutation boundaries")
        left, _ = paths(ops[0], 0, residual=True)
        right, _ = paths(changed, 1, residual=True)
        try:
            for l, r in zip(left, right, strict=True):
                need(l[:2] == r[:2], "residual effects or guards")
        except ValueError as exc:
            print("rejected at", hex(MOVE+off), str(exc))
            continue
        raise ValueError(hex(off))
    for off in (0x3f3, 0x40b, 0x414, 0x425, 0x8bd, 0x8c5, 0x8ef, 0x4ea):
        bad = bytearray(y)
        bad[off] ^= 1
        try:
            guards(ops[0],decode(bad))
        except ValueError:
            continue
        raise ValueError(hex(off))
    print("eight branch inversions rejected")


if __name__ == "__main__":
    main()
