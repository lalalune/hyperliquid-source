#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-011 #3918: what the read precompiles of node #115 give for a state, and that the blocks of the EVM use them.

Runs the callbacks (reads.py), chains of blocks whose token contracts call them (blocks.py) and the callbacks after order
actions (orders.py) in the interpreter, compares the results with vectors.txt, chains.txt and orders.txt, and changes one
byte of the target at a time. The pinned ELF is read as data and never executed. Prints observations.txt. `--write`
replaces the three files.
"""
import collections
import importlib.util
import struct
import sys

import reads as R
import blocks as B
import orders as Q

HERE, X, require = R.HERE, R.X, R.require
READS = (
    0x0804, 0x0810,
    0x0800, 0x0803, 0x0806, 0x0807, 0x080A, 0x080F, 0x0813,
)
# Address of one operand byte, its value, another value, the state and the precompile whose replies must change.
CONTROLS = (
    ("0x0804: stakes at context +0x20 -> +0x40", 0x38E17D7, 0x20, 0x40, "stakes", 0x0804),
    ("0x0804: offset of the array 0x20 -> 0x40", 0x38E1DE0, 0x20, 0x40, "stakes", 0x0804),
    ("0x0804: wei word -> time word", 0x38E1CDD, 0xF0, 0xF8, "stakes", 0x0804),
    ("0x0804: 1000 -> 1001 milliseconds in a second", 0x3D7032F, 0xE8, 0xE9, "twelve-stakes", 0x0804),
    ("0x0804: no floor at 1970: cmovle -> cmovg", 0x3D7033B, 0x4E, 0x4F, "twelve-stakes", 0x0804),
    ("0x0810: users at context +0x40 -> +0x20", 0x38E3D5B, 0x40, 0x20, "one-user", 0x0810),
    ("0x0810: address of a row at +0x48 -> +0x40", 0x38E3EB8, 0x48, 0x40, "one-user", 0x0810),
    ("0x0810: found -> not found: sete -> setne", 0x38E3F6B, 0x94, 0x95, "one-user", 0x0810),
    ("0x0806: mark at +0x20 -> +0x0 of the prices", 0x38E79C3, 0x20, 0x00, "three-dexes", 0x0806),
    ("0x080a: margin table -> asset flags", 0x38E5449, 0x18, 0x1C, "three-dexes", 0x080A),
    ("0x080a: size decimals -> margin mode", 0x38E5365, 0x1D, 0x1C, "three-dexes", 0x080A),
    ("0x080f: isolated positions left out", 0x38E3178, 0x01, 0x00, "three-dexes", 0x080F),
    ("0x080f: maintenance instead of initial margin", 0x38E317D, 0x01, 0x02, "three-dexes", 0x080F),
    ("0x080f: the sign of a mark price ignored: js -> jo", 0x448B811, 0x88, 0x80, "prices-over-63-bits", 0x080F),
    ("0x0813: largest default leverage 20 -> 19", 0x420AEE7, 0x14, 0x13, "three-dexes", 0x0813),
)
# createSubAccount 0x285c7e0 from the copy of the new address to the end of its row in the table of users.
NEW_ROW, NEW_ROW_END = 0x285D01D, 0x285D0C2


def sub_account_rows(img):
    """The users of the exchange (+0x968) before and after the creation of a sub-account has passed its checks."""
    spec = importlib.util.spec_from_file_location("user_table", HERE.parent / "RE-012-i11361-user-table-role" / "verify.py")
    T = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(T)
    out = []
    for known, child in ((), b"\x5a" * 20), (T.USERS[:3], b"\x5a" * 20), (T.USERS[:3], T.USERS[1]):
        world = T.World(img, [None])
        world.table(0x968, known)
        m, mem = world.m, world.mem
        m.regs = [X.POISON] * 16
        m.regs[X.RSP], m.regs[13] = X.STACK_TOP - 0x1000, world.state
        mem.put_bytes(m.regs[X.RSP] + 0x20, child)
        pc = NEW_ROW
        while pc != NEW_ROW_END:
            pc = m.step(X.decode(m.read_code, pc))
        _, rows, count = struct.unpack("<3Q", mem.bytes_at(world.state + 0x968, 24))
        users = [mem.bytes_at(rows + T.STRIDE * i + T.KEY, 20) for i in range(count)]
        require(users == list(dict.fromkeys([*known, child])), "one row for each user")
        out.append("%d users, sub-account 0x%s..: %d rows" % (len(known), child.hex()[:8], count))
    return out


def compare(name, lines):
    path, text = HERE / name, "\n".join(lines) + "\n"
    if "--write" in sys.argv:
        path.write_text(text)
    require(path.read_text() == text, name)


def main():
    img = X.load_image()
    print("Linux x86-64 node #115", X.SHA256)
    print("# callbacks")
    for suffix in READS:
        print("%#06x: %#x" % (suffix, R.W.callback(img, suffix)))
    found = R.vectors(img)
    compare("vectors.txt", found)
    kinds = collections.Counter((line.split()[1], line.split()[4]) for line in found if line.startswith("call "))
    for suffix in READS:
        print("%#06x: %s" % (suffix, ", ".join("%d %s" % (n, kind) for (of, kind), n in sorted(kinds.items()) if of == "%04x" % suffix)))
    texts = {line.split()[5] for line in found if line.startswith("call ") and line.split()[4] == "error"}
    print("errors:", ", ".join(sorted({"Asset_N_is_out_of_range." if t.startswith("Asset") else t for t in texts})))
    print("# a new sub-account in the table of users")
    print("\n".join(sub_account_rows(img)))
    print("# a margin table that the DEX does not have")
    for suffix, data in ((0x080A, R.word(0)), (0x0813, R.word(R.USER) + R.word(0))):
        try:
            print("%#06x: %s" % (suffix, R.World(img, R.State("no-table", ["dex", R.asset(b"A", 60)])).read(suffix, data, R.GAS)))
        except X.Halt as stop:
            print("%#06x: stopped: %s" % (suffix, stop))
    print("# controls: one byte of the target changed")
    for name, va, old, new, state, suffix in CONTROLS:
        require(img.blob[img.offset(va)] == old, "%#x holds %#x" % (va, img.blob[img.offset(va)]))
        mine = lambda lines: [line for line in lines if line.startswith("call %04x" % suffix)]  # noqa: B023, E731
        same = mine(R.vectors(img, only={state}))
        try:
            changed = mine(R.vectors(img, {va: new}, {state})) != same
        except (X.Halt, X.EvidenceError, SystemExit, struct.error, UnicodeDecodeError) as stop:
            changed = "stopped: %s" % str(stop)[:50]
        require(changed, "control " + name)
        print("%#x %s: %s" % (va, name, "replies differ" if changed is True else changed))
    B.main(img, compare)
    Q.main(img, compare)


if __name__ == "__main__":
    main()
