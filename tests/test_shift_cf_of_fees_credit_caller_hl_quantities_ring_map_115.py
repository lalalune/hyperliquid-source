import importlib.util, pathlib, sys, types, unittest
for name, attrs in (("elf_index", {"sections": lambda *a: None}),
                    ("fde_extents", {"eh_frame_records": lambda *a: None}),
                    ("token_decimal_scaling_115", {})):
    mod = types.ModuleType(name)
    for k, v in attrs.items(): setattr(mod, k, v)
    sys.modules.setdefault(name, mod)
ROOT = pathlib.Path(__file__).resolve().parents[1]
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod
MODULES = [load("fees_credit_caller_115"), load("hl_quantities_ring_map_115")]
# (op, width_bytes, value, count, result, cf, of)  of=None: undefined for count>1, not checked
CASES = [
    ("shl", 1, 0xC0, 1, 0x80, True, False), ("shl", 1, 0x40, 1, 0x80, False, True),
    ("shl", 1, 0x81, 2, 0x04, False, None), ("shl", 1, 0xFF, 8, 0x00, True, None),
    ("shl", 1, 0xFF, 9, 0x00, False, None), ("shl", 2, 0x8001, 1, 0x0002, True, True),
    ("shl", 4, 0x80000000, 1, 0x00000000, True, True), ("shl", 8, 1 << 63, 1, 0, True, True),
    ("shr", 1, 0x81, 1, 0x40, True, True), ("shr", 1, 0x01, 1, 0x00, True, False),
    ("shr", 1, 0xFF, 8, 0x00, True, None), ("shr", 1, 0xFF, 9, 0x00, False, None),
    ("shr", 4, 0x80000001, 1, 0x40000000, True, True), ("shr", 8, (1 << 64) - 1, 63, 1, True, None),
    ("sar", 1, 0x81, 1, 0xC0, True, False), ("sar", 1, 0x01, 1, 0x00, True, False),
    ("sar", 1, 0x80, 9, 0xFF, True, None), ("sar", 1, 0x7F, 9, 0x00, False, None),
    ("sar", 2, 0x8001, 15, 0xFFFF, False, None), ("sar", 8, 1 << 63, 63, (1 << 64) - 1, False, None),
]
class ShiftFlags(unittest.TestCase):
    def run_case(self, mod, op, width, value, count):
        m = mod.Machine.__new__(mod.Machine)
        m.regs = [0] * 16; m.regs[0] = value
        m.cf = m.of = m.zf = m.sf = m.pf = True  # sentinels
        m.step(mod.Insn(0, 1, op, ("r", 0), ("i", count), width))
        return m
    def test_shift_cf_of_pf(self):
        for mod in MODULES:
            for op, width, value, count, result, cf, of in CASES:
                with self.subTest(mod=mod.__name__, op=op, width=width, value=value, count=count):
                    m = self.run_case(mod, op, width, value, count)
                    self.assertEqual(m.regs[0] & mod.MASK[width], result)
                    self.assertEqual(m.cf, cf)
                    if of is not None: self.assertEqual(m.of, of)
                    self.assertEqual(m.pf, bin(result & 0xFF).count("1") % 2 == 0)
                    self.assertEqual(m.zf, result == 0)
                    self.assertEqual(m.sf, bool(result & mod.SIGN[width]))
    def test_count_zero_preserves_flags(self):
        for mod in MODULES:
            for op in ("shl", "shr", "sar"):
                for count in (0, 32):  # 32 masks to 0 at width 4
                    m = self.run_case(mod, op, 4, 0x12345678, count)
                    self.assertEqual(m.regs[0], 0x12345678)
                    self.assertTrue(m.cf and m.of and m.zf and m.sf and m.pf)
if __name__ == "__main__":
    unittest.main()
