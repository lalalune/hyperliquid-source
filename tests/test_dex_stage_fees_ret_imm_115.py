#!/usr/bin/env python3
"""RET imm16 (C2, callee cleanup) in the dex-registry stage-writers and
fees-credit-caller x86 interpreters (#115).

Both decoders executed plain RET (C3) but refused C2, so a callee that
drops its own stack arguments (push arg; push arg; call f; f: ret 16)
hit "unsupported opcode" / "undecodable opcode".  The same byte program
runs on both machines: two pushed arguments, a call, ret 16 in the
callee, then mov eax, 42 / ret in the caller.  Both run() harnesses
assert a balanced stack at the sentinel return, which only holds if
ret 16 really skipped the two argument slots.  Decode checks cover the
unsigned imm16 (0x8000 must not sign-extend) and refusal of the 66h /
F3-prefixed forms, which are not the plain 64-bit RET imm16.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
ENTRY = 0x1000
# push rcx; push rdx; call +6 (to FUNC); mov eax, 42; ret; FUNC: ret 16
CODE = bytes.fromhex("51 52 e8 06000000 b8 2a000000 c3 c2 1000".replace(" ", ""))
FUNC = ENTRY + len(CODE) - 3


def load(name, stubs):
    saved = {k: sys.modules.get(k) for k in stubs}
    sys.modules.update(stubs)
    try:
        spec = importlib.util.spec_from_file_location(name, TOOLS / (name + ".py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v


def load_dex():
    eng = types.ModuleType("hip3_subrecord_helpers_115")

    class Reject(Exception):
        pass

    eng.TARGET = eng.SHA115 = None
    eng.Reject = Reject
    eng.Image = object
    eng.sx = lambda v, bits: v - (1 << bits) if v >> (bits - 1) else v
    return load("dex_registry_stage_writers_115", {
        "elf_index": types.ModuleType("elf_index"),
        "fde_extents": types.ModuleType("fde_extents"),
        "hip3_subrecord_helpers_115": eng,
    })


def load_fees():
    elf = types.ModuleType("elf_index")
    elf.sections = lambda blob: []
    fde = types.ModuleType("fde_extents")
    fde.eh_frame_records = lambda blob, sections: (None, [])
    return load("fees_credit_caller_115", {
        "elf_index": elf,
        "fde_extents": fde,
        "token_decimal_scaling_115": types.ModuleType("token_decimal_scaling_115"),
    })


class DexImage:
    def __init__(self, code):
        self.code = code
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        chunk = self.code[va - ENTRY:va - ENTRY + n]
        return chunk + bytes(n - len(chunk))


class FeesImage:
    def __init__(self, code):
        self.blob = code + bytes(64)

    def offset(self, va):
        if not ENTRY <= va < ENTRY + len(self.blob):
            raise fees.EvidenceError("outside")
        return va - ENTRY


dex = load_dex()
fees = load_fees()


class RetImm16(unittest.TestCase):
    def test_dex_run_balances_stack(self):
        machine = dex.Machine(DexImage(CODE), {ENTRY, FUNC}, {}, {}, set())
        machine.run(ENTRY)  # raises Reject if ret 16 leaves args behind
        self.assertEqual(machine.regs[0], 42)
        self.assertEqual(machine.regs[4], dex.STACK_TOP)

    def test_fees_run_balances_stack(self):
        machine = fees.Machine(FeesImage(CODE))
        machine.real = frozenset({FUNC})
        self.assertEqual(machine.run(ENTRY, {}), 42)

    def test_decode_unsigned_imm16(self):
        ins = dex.decode(DexImage(bytes.fromhex("c20080")), ENTRY)
        self.assertEqual((ins.mn, ins.imm, ins.length), ("ret", 0x8000, 3))
        row = fees.decode(lambda va, n: bytes.fromhex("c20080") + bytes(n), ENTRY)
        self.assertEqual((row.op, row.target, row.size), ("ret", 0x8000, 3))

    def test_prefixed_forms_refused(self):
        for raw in ("66c21000", "f3c21000"):
            with self.assertRaises(dex.Reject):
                dex.decode(DexImage(bytes.fromhex(raw)), ENTRY)
            with self.assertRaises(fees.EvidenceError):
                fees.decode(lambda va, n, r=raw: bytes.fromhex(r) + bytes(n), ENTRY)
        with self.assertRaises(fees.EvidenceError):
            fees.decode(lambda va, n: bytes.fromhex("f2c21000") + bytes(n), ENTRY)

    def test_plain_ret_control(self):
        ins = dex.decode(DexImage(bytes.fromhex("c3")), ENTRY)
        self.assertEqual((ins.mn, ins.imm), ("ret", None))
        row = fees.decode(lambda va, n: bytes.fromhex("c3") + bytes(n), ENTRY)
        self.assertEqual((row.op, row.target), ("ret", None))


if __name__ == "__main__":
    unittest.main()
