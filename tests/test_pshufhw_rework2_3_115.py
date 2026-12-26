import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents", "decimal_from_f64_115"):
    sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
sys.modules["decimal_from_f64_115"].spec_kernel = lambda *a: None
MODULES = ['re11_stack_control115', 're16_state_compose115', 're21_storage_opcodes_b115', 're21_transfer_balance115', 'risk_outcome_set_115']
PUNPCK_MODULES = ['re11_stack_control115', 're16_state_compose115']
class FakeImage:
    relative = {}
    def __init__(self, code): self._code = code
    def code(self, va, size): return (self._code + bytes(16))[:size]
    def section_of(self, va): return (None, None)
    def read(self, va, size): return bytes(size)
def run(m, raw, xmm):
    machine = m.Machine(FakeImage(raw))
    for index, value in xmm.items(): machine.xmm[index] = value
    machine.step(0x400000)
    return machine
def words(values): return sum(w << (16 * i) for i, w in enumerate(values))
class T(unittest.TestCase):
    def test_pshufhw_pshuflw_pshufd(self):
        # F3 0F 70 is PSHUFHW (shuffle high words, copy low qword),
        # F2 0F 70 is PSHUFLW, 66 0F 70 is PSHUFD (Intel SDM Vol. 2).
        # These copies rejected F3 0F 70 outright.
        src = words([10, 11, 12, 13, 20, 21, 22, 23])
        cases = [
            (bytes.fromhex("f30f70c11b"), words([10, 11, 12, 13, 23, 22, 21, 20])),
            (bytes.fromhex("f20f70c11b"), words([13, 12, 11, 10, 20, 21, 22, 23])),
            (bytes.fromhex("660f70c11b"),
             sum(w << (32 * i) for i, w in enumerate(
                 [23 << 16 | 22, 21 << 16 | 20, 13 << 16 | 12, 11 << 16 | 10]))),
        ]
        for name in MODULES:
            m = __import__(name)
            for raw, expected in cases:
                with self.subTest(mod=name, raw=raw.hex()):
                    self.assertEqual(run(m, raw, {1: src}).xmm[0], expected)
    def test_punpcklqdq_punpckhqdq(self):
        # 66 0F 6C is PUNPCKLQDQ (low qwords), 66 0F 6D is
        # PUNPCKHQDQ (high qwords). Where 6C was modelled, 6D was
        # rejected.
        a = (0xAAAA << 64) | 0x1111
        b = (0xBBBB << 64) | 0x2222
        cases = [
            (bytes.fromhex("660f6cc1"), (0x2222 << 64) | 0x1111),
            (bytes.fromhex("660f6dc1"), (0xBBBB << 64) | 0xAAAA),
        ]
        for name in PUNPCK_MODULES:
            m = __import__(name)
            for raw, expected in cases:
                with self.subTest(mod=name, raw=raw.hex()):
                    self.assertEqual(run(m, raw, {0: a, 1: b}).xmm[0], expected)
if __name__ == "__main__":
    unittest.main()
