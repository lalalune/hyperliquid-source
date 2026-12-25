import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_scaled_u64 as cpu  # noqa: E402
import hash_signature_record_115  # noqa: E402
import abci_state_save_timed_115  # noqa: E402
import tracker_lookup_watermark_115  # noqa: E402

MODS = (hash_signature_record_115, abci_state_save_timed_115, tracker_lookup_watermark_115,)


class _DummyImage:
    def __init__(self, code):
        self.data = bytes(code) + b"\x90" * 8
        self._cache = {}

    def fetch(self, va):
        if va not in self._cache:
            self._cache[va] = cpu.decode(self.data, va - 0x1000, va)
        return self._cache[va]


def _step_one(mod, code, rax_in):
    img = _DummyImage(code)
    m = mod.Machine.__new__(mod.Machine)
    cpu.Machine.__init__(m, img)
    m.pc = 0x1000
    m.set_reg(cpu.RAX, rax_in)
    m.step()
    return m.get(cpu.RAX, 64), m.pc


class TestCbwCwdeCdqe0x98(unittest.TestCase):
    def test_cbw_cwde_cdqe(self):
        for mod in MODS:
            # 66 98 (cbw): sign-extends AL (0x80) to AX (0xff80), preserving bits 63:16
            rax, pc = _step_one(mod, b"\x66\x98", 0x1122334455660080)
            self.assertEqual(rax, 0x112233445566FF80, mod.__name__)
            self.assertEqual(pc, 0x1002, mod.__name__)

            # 98 (cwde): sign-extends AX (0x8001) to EAX (0xffff8001), zero-extending upper 32 bits
            rax2, pc2 = _step_one(mod, b"\x98", 0x1122334455668001)
            self.assertEqual(rax2, 0x00000000FFFF8001, mod.__name__)
            self.assertEqual(pc2, 0x1001, mod.__name__)

            # 48 98 (cdqe) & 66 48 98 (REX.W overrides 66h)
            rax3, pc3 = _step_one(mod, b"\x48\x98", 0x0000000080000001)
            self.assertEqual(rax3, 0xFFFFFFFF80000001, mod.__name__)
            self.assertEqual(pc3, 0x1002, mod.__name__)
            rax4, pc4 = _step_one(mod, b"\x66\x48\x98", 0x0000000080000001)
            self.assertEqual(rax4, 0xFFFFFFFF80000001, mod.__name__)
            self.assertEqual(pc4, 0x1003, mod.__name__)


if __name__ == "__main__":
    unittest.main()
