#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""The calls of node #115 that make a row of the user table (Exchange +0x968), in both copies of the code.

  python3 -B rows.py          # compare with rows.tsv, then the controls
  python3 -B rows.py --write  # rewrite rows.tsv

Static: the pinned ELF is only read. census.py of RE-015-i3921-cum-ledger-writers-115 finds the calls of the two inserters and
follows each new row to the words that its caller writes. The words tell what the row is made for (KINDS). A call that writes
none has the kind of the function of the first copy that shares most constants, displacements and callees with its own.
"""
import argparse
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-015-i3921-cum-ledger-writers-115"))
import census as C  # noqa: E402
from capstone import x86_const as X  # noqa: E402

F = C.F
FIRST, SECOND = C.INSERTERS  # 0x26f6bd0 and 0x582c250, one for each copy
SHIFT = 0xB70  # of the exchange fields, in half of the functions of the second copy
KINDS = {"+0x8 +0x30 +0x38": "charge", "+0x10": "move", "+0x10 +0x18": "move", "+0x18": "debit", "+0x20": "order",
         "+0x3c": "class", "+0x3e": "mark"}
# The functions of the first copy that write no word of the row (sites.tsv of RE-012-i11361-user-table-role).
SILENT = {0x285C7E0: "sub-account", 0x2A8CBC0: "lookup", 0x2C52480: "genesis", 0x2C552F0: "vote"}
# Address, byte, new byte, what the calls look like then.
CONTROLS = [(0x59134FD, 0x20, 0x10, "the count of the orders is a move"),
            (0x5484EE5, 0x08, 0x20, "the charge of the admission writes another word"),
            (0x55C2B72, 0xDA, 0xDB, "a genesis inserts no row")]


def features(function):
    """The constants of a function, the displacements from what is not the stack, and its callees."""
    found = Counter()
    for ins in F.code(function, F.ENDS[function]).values():
        for op in ins.operands:
            if op.type == X.X86_OP_IMM:
                if ins.mnemonic == "call":
                    found["callee", op.imm] += 1
                elif ins.mnemonic[0] != "j" and abs(op.imm) >= 0x20:
                    found["constant", op.imm] += 1
            elif op.type == X.X86_OP_MEM and op.mem.base:
                base = ins.reg_name(op.mem.base)
                slot = ins.address + ins.size + op.mem.disp
                if base == "rip" and ins.mnemonic == "call" and slot in F.REL:
                    found["callee", F.REL[slot]] += 1
                elif base not in ("rip", "rsp") and abs(op.mem.disp) >= 0x30:
                    found["field", op.mem.disp] += 1
    return found


def shared(first, second):
    """The part that two functions have in common, for the better of the two layouts of the second."""
    moved = Counter()
    for (kind, value), count in second.items():
        moved[kind, value - SHIFT if kind == "field" and value >= 0x700 + SHIFT else value] += count
    return max(sum((first & other).values()) / sum((first | other).values()) for other in (second, moved))


def rows():
    """(inserter, function, call, words, kind, twin) of each call. A twin is at least twice as near as the next function."""
    index = C.call_index()
    inserter = {call: target for target in C.INSERTERS for _, call in C.callers(index, target)}
    calls = []
    for function, call, stores in C.created(index):
        offsets = sorted(int(offset[4:], 16) for offset in stores)
        calls.append((inserter[call], function, call, " ".join(f"+{offset:#x}" for offset in offsets) or "-"))
    known = {function: features(function) for copy, function, *_ in calls if copy == FIRST}
    out = []
    for copy, function, call, words in calls:
        twin = None
        if copy == SECOND:
            near = sorted(((shared(known[at], features(function)), at) for at in known), reverse=True)
            twin = near[0][1] if near[0][0] >= 2 * near[1][0] else None
        kind = KINDS.get(words) if words != "-" else SILENT.get(twin or function)
        if not kind:
            raise SystemExit(f"{call:#x} makes a row for an unknown reason ({words})")
        out.append((copy, function, call, words, kind, twin))
    return out


def patched(at, byte):
    """The calls with one byte of the code changed."""
    blob, text = F.IMG.blob, F.TB
    F.IMG.blob = blob[:F.IMG.offset(at)] + bytes([byte]) + blob[F.IMG.offset(at) + 1:]
    F.TB = text[:at - F.TVA] + bytes([byte]) + text[at - F.TVA + 1:]
    F.CODE.clear()
    try:
        return rows()
    except SystemExit:
        return None
    finally:
        F.IMG.blob, F.TB = blob, text
        F.CODE.clear()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    found = rows()
    body = "inserter\tfunction\tcall\twords\tkind\ttwin\n"
    for copy, function, call, words, kind, twin in found:
        body += f"{copy:#x}\t{function:#x}\t{call:#x}\t{words}\t{kind}\t" + (f"{twin:#x}\n" if twin else "-\n")
    if parser.parse_args().write:
        (HERE / "rows.tsv").write_text(body)
    if (HERE / "rows.tsv").read_text() != body:
        raise SystemExit("rows.tsv differs from the target")
    inner = C.callers(C.call_index(), 0x4EF54C0)
    if inner != [(SECOND, 0x582C2A1)]:
        raise SystemExit("0x4ef54c0 has other callers than 0x582c250")
    own = {}
    for _, function, _, _, kind, _ in found:
        own.setdefault(function, set()).add(kind)
    for _, function, call, _, kind, twin in found:
        # The accrual is a function in the first copy, and in the second also a part of its callers.
        if twin and kind != "move" and kind not in own[twin]:
            raise SystemExit(f"{call:#x} is a {kind}, and its twin {twin:#x} has none")
    count = Counter((copy, kind) for copy, _, _, _, kind, _ in found)
    print(f"{sum(row[0] == FIRST for row in found)} calls of {FIRST:#x} and {sum(row[0] == SECOND for row in found)} of {SECOND:#x} make a row")
    for kind in sorted({kind for _, kind in count}):
        if not count[FIRST, kind] or not count[SECOND, kind]:
            raise SystemExit(f"{kind} is in one copy only")
        print(f"{kind}: {count[FIRST, kind]} and {count[SECOND, kind]}")
    twins = {row[1]: row[5] for row in found if row[0] == SECOND}
    print(f"{sum(map(bool, twins.values()))} of the {len(twins)} functions with {SECOND:#x} have a twin")
    for at, old, new, what in CONTROLS:
        if F.IMG.blob[F.IMG.offset(at)] != old:
            raise SystemExit(f"byte at {at:#x}")
        if patched(at, new) == found:
            raise SystemExit(f"control {at:#x} is not detected")
        print(f"{at:#x} {old:#04x} -> {new:#04x}: detected ({what})")


if __name__ == "__main__":
    main()
