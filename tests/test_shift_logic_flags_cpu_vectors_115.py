"""c1/d1 shifts, rol, shld/shrd and logic-op flags of 18 #115 emulators.

The expected (result, CF, OF) triples are architectural x86-64 results checked
by running the same register-form bytes on a CPU. OF is None where the
architecture leaves it undefined (masked count above 1).
"""
import importlib
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))

TOP = 1 << 63
SHIFTS = [  # code, rax, result, CF, OF
    ("48d1e0", TOP | 1, 2, True, True),
    ("48c1e002", 1 << 62, 0, True, None),
    ("48d1e8", TOP | 1, 1 << 62, True, True),
    ("48c1e802", 2, 0, True, None),
    ("48d1c0", TOP, 1, True, True),
    ("48c1c002", 1 << 62, 1, True, None),
    ("66c1c010", 0x8001, 0x8001, True, None),
    ("66c1e011", 0xFFFF, 0, False, None),
]
SAR = [("48d1f8", TOP | 1, 3 << 62, True, False), ("48c1f802", TOP | 2, 7 << 61, True, None)]
WITH_SAR = (
    "re11_sstore_gas115",
    "re21_storage_opcodes_b115",
    "re11_arith_exp_bitwise115",
    "re015_rmp_seq_newtype_115",
    "re015_rmp_vecdeque_u64_115",
    "re015_rmp_write_uint_b_115",
    "re015_signed_action_rmp_115",
    "re11_call_family115",
    "re11_stack_control115",
    "re11_transient_storage115",
    "re16_db_home_chain115",
    "re16_state_materialize115",
    "risk_outcome_set_115",
    "rmp_map_pairs_115",
)
WITHOUT_SAR = (
    "re21_tx_admission115",
    "re11_access_list115",
    "re11_storage_cache_load115",
    "re21_payer_schedule115",
)
ALL = WITH_SAR + WITHOUT_SAR


class FakeImage:
    def __init__(self, code):
        self.buf = code + b"\x90" * 16

    def code(self, va, n):
        return self.buf[va - 0x1000:va - 0x1000 + n]


def run(name, code, rax, rcx=0):
    cls = importlib.import_module(name).Machine
    m = cls.__new__(cls)
    m.image, m.cache, m.override, m.seen = FakeImage(bytes.fromhex(code)), {}, {}, set()
    m.regs, m.xmm = [rax, rcx] + [0] * 14, [0] * 16
    m.regions, m.stubs, m.words, m.stops, m.calls = [], {}, {}, set(), []
    m.steps = m.writes = 0
    m.cf = m.of = m.zf = m.sf = m.pf = True
    m.step(0x1000)
    return m


class ShiftLogicFlags(unittest.TestCase):
    def check(self, name, code, rax, want, rcx=0):
        with self.subTest(tool=name, code=code):
            m = run(name, code, rax, rcx)
            self.assertEqual((m.regs[0], m.cf, m.of), want)

    def test_immediate_and_one_bit_shifts(self):
        for name in ALL:
            for code, rax, *want in SHIFTS + (SAR if name in WITH_SAR else []):
                self.check(name, code, rax, tuple(want))

    def test_shifts_by_cl(self):
        for name in ALL:
            if name in ("re21_tx_admission115", "re21_payer_schedule115"):
                continue  # d3 is outside their decoded subset
            self.check(name, "48d3e0", TOP | 1, (2, True, True), rcx=1)
            self.check(name, "48d3e8", 2, (0, True, None), rcx=2)
            self.check(name, "48d3e0", 5, (5, True, True), rcx=64)

    def test_zero_count_changes_nothing(self):
        for name in ALL:
            for code in ("48c1e040", "48c1e840", "48c1c040"):
                self.check(name, code, 5, (5, True, True))
                m = run(name, code, 5)
                self.assertEqual((m.zf, m.sf), (True, True))

    def test_logic_ops_clear_of(self):
        for name in ALL:
            for code, want in (("4809c8", 7), ("4821c8", 1), ("4831c8", 6), ("4885c8", 5)):
                self.check(name, code, 5, (want, False, False), rcx=3)

    def test_double_shifts_of(self):
        name = "re11_arith_exp_bitwise115"
        self.check(name, "480fa4c801", 1 << 62, (TOP, False, True))
        self.check(name, "480fa4c802", 1 << 62, (0, True, None))
        self.check(name, "480facc801", 1, (TOP, True, True), rcx=1)
        self.check(name, "480fa5c8", TOP, (1, True, True), rcx=TOP | 1)


if __name__ == "__main__":
    unittest.main()
