#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: the budget checks of POST /evm and eth_getLogs in node #115 allow every request.

Reads the pinned ELF as data; nothing of it is executed. Interprets the check 0x29c15b0 that /evm
makes before a call and the charge 0x2502740 that eth_getLogs makes for a long range, and reads
from the instructions that each can only return zero. Prints the observations.
"""
import importlib.util
import pathlib
import struct

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("i11361_seal", HERE.parent / "RE-012-i11361-block-seal/verify.py")
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
X, require = S.X, S.require

CHECK, CHARGE, CHARGE_SCOPE = 0x29C15B0, 0x2502740, 0x29B30C0
SAMPLER, NOW = 0x1562120, 0x5C842E0
LOCK, ENV, PLACE, UNITS = S.H + 0x8000, S.H + 0x9000, S.H + 0x9100, S.H + 0x9200
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def body(image, start):
    start, end = image.fde(start)[:2]
    return list(MD.disasm(image.blob[image.offset(start):image.offset(start) + end - start], start))


def check(image, patches=None):
    """The results of 0x29c15b0, and of 0x2502740 for some charges, with the sampling flag clear and set."""
    run, rows = S.Run(image, patches), []
    m, mem, real = run.m, run.m.memory, run.m.real
    for name, flag, units in [(CHECK, 0, 0), (CHECK, 1, 0), (CHARGE, 0, 1), (CHARGE, 1, 1), (CHARGE, 0, 2**64 - 1)]:
        run.fresh()
        clocks, samples = [], []

        def now(m):
            clocks.append(1)
            m.regs[X.RAX], m.regs[X.RDX], m.keep_rdx = 1000 + len(clocks), 0, True

        def sample(m):
            samples.append(m.regs[X.RDI])
            m.regs[X.RAX] = 1
        m.real = real
        for at, hook in (NOW, now), (SAMPLER, sample):
            m.slots[at] = m.calls[at] = hook
            m.real = S.Without(m.real, at)
        mem.put_bytes(LOCK, bytes(0x400))
        mem.write(LOCK + 0x2C8, 1, flag)
        mem.put_bytes(ENV, struct.pack("<4Q", LOCK, PLACE, PLACE, PLACE))
        mem.write(UNITS, 8, units)
        key = ENV if name == CHECK else PLACE
        m.run(name, {X.RDI: LOCK, X.RSI: key, X.RDX: UNITS if units else 0, X.RCX: PLACE})
        rows.append((hex(name), units, flag, m.regs[X.RAX] & 0xFF, len(clocks), samples, mem.read(LOCK + 0x2D0, 1)))
    return rows


def returns(image, function):
    """Every way out of the function that returns passes `xor eax, eax`."""
    code = body(image, function)
    out = [k for k, i in enumerate(code) if i.mnemonic == "ret"]
    require(len(out) == 1, "one return")
    k = out[0]
    while code[k].mnemonic != "xor":
        k -= 1
        require(code[k].mnemonic in ("pop", "add", "xor"), "only the frame is taken down")
    require(code[k].op_str == "eax, eax", "zero")
    inside = {i.address for i in code[k + 1:out[0] + 1]}
    for i in code:
        for op in i.operands:
            require(not (i.group(1) and op.type == X86_OP_IMM and op.imm in inside), "no jump past it")
    return code[k].address, code[out[0]].address


CONTROLS = [(0x29C1DA9, 0xB0, "check", "a check that returns its first byte"),
            (0x29B38B9, 0xB0, "check", "a charge that returns its first byte"),
            (0x2A3511B, 0x02, "check", "another sampling flag")]


def main():
    image = X.load_image()
    found = dict(check=check(image))
    print("the check of /evm and the charge of eth_getLogs: units, flag at +0x2c8, result, clock reads, "
          "sampler calls, lock afterwards")
    for row in found["check"]:
        print(" ", *row)
    require([row[3] for row in found["check"]] == [0] * 5, "always allowed")
    for function in CHECK, CHARGE_SCOPE:
        print(f"  {function:#x} has one return: xor eax, eax at %#x, ret at %#x" % returns(image, function))
    for at, value, part, name in CONTROLS:
        require(image.blob[image.offset(at)] != value, name)
        try:
            same = globals()[part](image, {at: value}) == found[part]
        except (S.X.EvidenceError, S.X.Halt, S.X.Panicked, SystemExit):
            same = False
        require(not same, "rejected: " + name)
        print(f"control {at:#x}={value:#x}, {name}: rejected")


if __name__ == "__main__":
    main()
