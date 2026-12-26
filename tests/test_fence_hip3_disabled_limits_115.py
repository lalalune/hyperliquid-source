#!/usr/bin/env python3
"""LFENCE/MFENCE/SFENCE (0F AE /5-/7, mod=3) in the HIP-3 tools (#115).

Both interpreters decoded the 0F 1F multi-byte NOP but refused the
memory fences outright ("unsupported opcode 0xfae"), although
0f ae e8/f0/f8 are the defined LFENCE/MFENCE/SFENCE encodings in
64-bit mode.  The r/m field is ignored; no register, memory or flag
state changes.  Memory forms of 0F AE (FXSAVE/CLFLUSH family),
register /0-/4 forms and the F3 (INCSSP) forms stay refused.
"""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("hip3_disabled_state_codec_115"),
           load("hip3_limits_schema_codec_115")]
VA = 0x400000


class FakeImage:
    def __init__(self, code):
        self.code = code
        self.cache = {}

    def read(self, va, n):
        off = va - VA
        return self.code[off:off + n].ljust(n, b"\x90")


def run(module, hexbytes):
    code = bytes.fromhex(hexbytes)
    image = FakeImage(code)
    ins = module.decode(image, VA)
    machine = module.Machine(image, {})
    for r in range(16):
        machine.regs[r] = 0x1111_0000 + r
    machine.zf = machine.cf = True
    if hasattr(machine, "sf"):
        machine.sf = True
    if hasattr(machine, "of"):
        machine.of = True
    regs_before = dict(machine.regs)
    machine.run(VA)  # fence(s) then RET to the return sentinel
    return ins, machine, regs_before


class FenceHip3(unittest.TestCase):
    def test_each_fence_decodes_and_steps_as_noop(self):
        for module in MODULES:
            for code, name in (("0faee8", "lfence"), ("0faef0", "mfence"),
                               ("0faef8", "sfence")):
                with self.subTest(module=module.__name__, op=name):
                    ins, m, before = run(module, code + "c3")
                    self.assertEqual((ins.op, ins.length), (name, 3))
                    self.assertEqual(ins.raw, bytes.fromhex(code))
                    # Only RSP moved (RET popped the sentinel slot).
                    self.assertEqual(
                        {r: v for r, v in m.regs.items() if r != 4},
                        {r: v for r, v in before.items() if r != 4})
                    self.assertTrue(m.zf and m.cf)
                    if hasattr(m, "sf"):
                        self.assertTrue(m.sf)
                    if hasattr(m, "of"):
                        self.assertTrue(m.of)
                    if hasattr(m, "trace"):
                        self.assertEqual(m.trace, [VA, VA + 3])

    def test_rm_field_and_rex_ignored(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # r/m = 1..7 are the same fences; REX.W does not change them.
                for code, name, length in (("0faee9", "lfence", 3),
                                           ("0faeff", "sfence", 3),
                                           ("480faef0", "mfence", 4)):
                    ins, m, _ = run(module, code + "c3")
                    self.assertEqual((ins.op, ins.length), (name, length))

    def test_non_fence_0fae_forms_stay_refused(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # /0-/4 register forms, memory forms (FXSAVE/CLFLUSH
                # family), 66h form and F3 INCSSP form.
                for code in ("0faec8", "0faed0", "0faed8", "0faee0",
                              "0fae00", "0fae38", "0fae3f",
                              "660faef8", "f30faee8"):
                    with self.assertRaises(module.Reject, msg=code):
                        module.decode(FakeImage(bytes.fromhex(code)), VA)


if __name__ == "__main__":
    unittest.main()
