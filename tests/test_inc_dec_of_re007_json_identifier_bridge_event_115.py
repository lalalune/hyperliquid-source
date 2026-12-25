import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bridge_event_name_codec_115  # noqa: E402
import re007_json_identifier_reader_115  # noqa: E402

MODULES = (re007_json_identifier_reader_115, bridge_event_name_codec_115)


class IncDecOverflowFlagTests(unittest.TestCase):
    def run_op(self, module, op, value, size=4, cf=True, of=False):
        insn = getattr(module, "Insn", None) or module.base.Insn
        machine = module.Machine.__new__(module.Machine)
        machine.image = None
        machine.stubs = {}
        machine.regs = {n: 0 for n in range(16)}
        machine.regs[0] = value
        machine.xmm = {n: 0 for n in range(16)}
        machine.mem = {}
        machine.zf = machine.sf = False
        machine.cf = cf
        # Sentinel OF preset opposite to the expected result: a stale OF
        # (inc/dec not writing OF at all) must fail every case below.
        machine.of = of
        machine.calls = []
        machine.trace = []
        machine.events = []
        seq = [
            insn(va=0x1000, length=2, raw=b"", op=op, size=size,
                 rm=("reg", 0)),
            insn(va=0x1002, length=1, raw=b"", op="ret", size=8),
        ]
        original = module.decode
        module.decode = lambda image, va: seq.pop(0)
        try:
            machine.run(0x1000)
        finally:
            module.decode = original
        return machine

    def check(self, op, value, expected_of, size=4, cf=True):
        for module in MODULES:
            with self.subTest(module=module.__name__, op=op,
                              value=value, size=size, cf=cf):
                machine = self.run_op(module, op, value, size=size, cf=cf,
                                      of=not expected_of)
                self.assertEqual(machine.of, expected_of)
                self.assertEqual(machine.cf, cf)

    def test_inc_sets_of_only_at_int_max_and_preserves_cf(self):
        for value, of in [(0x7FFFFFFF, True), (0x7FFFFFFE, False),
                          (0xFFFFFFFF, False), (0, False)]:
            self.check("inc", value, of, cf=True)
            self.check("inc", value, of, cf=False)

    def test_dec_sets_of_only_at_int_min_and_preserves_cf(self):
        for value, of in [(0x80000000, True), (0x80000001, False),
                          (0, False), (1, False)]:
            self.check("dec", value, of, cf=False)
            self.check("dec", value, of, cf=True)

    def test_byte_and_qword_width_overflow(self):
        self.check("inc", 0x7F, True, size=1)
        self.check("inc", 0xFF, False, size=1)
        self.check("dec", 0x80, True, size=1)
        self.check("dec", 0x00, False, size=1)
        self.check("inc", 0x7FFFFFFFFFFFFFFF, True, size=8)
        self.check("dec", 0x8000000000000000, True, size=8)
        self.check("inc", 0xFFFFFFFFFFFFFFFF, False, size=8)
        self.check("dec", 0x8000000000000001, False, size=8)


if __name__ == "__main__":
    unittest.main()
