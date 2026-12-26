import importlib, pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ("elf_index", "fde_extents", "decimal_from_f64_115"):
    sys.modules.setdefault(_n, _Stub(_n))
MODULES = ['action_timed_router_115', 'action_wire_nonce_admission_115', 'action_wire_signing_digest_115', 'bole_index_writer_115', 'bole_rate115', 'book_insert_ring_115']
# crc32 ecx, dl with seed 0x12345678 and source byte 0x41, verified on
# hardware: the 66h prefix is ignored on the F0 byte form.
CASES = ("f20f38f0ca", "66f20f38f0ca", "f2660f38f0ca")
class Crc32Byte66Tests(unittest.TestCase):
    def test_crc32_byte_66(self):
        for name in MODULES:
            mod = importlib.import_module(name)
            for text in CASES:
                code = bytes.fromhex(text)
                row = mod.decode(lambda va, n, c=code: c + b"\x90" * 32, 0x1000)
                self.assertEqual(row.op, "crc32", (name, text))
                self.assertEqual(row.size, len(code), (name, text))
                try:
                    machine = mod.Machine(None)
                except Exception:
                    machine = mod.Machine()
                machine.xmm = [0] * 16
                machine.regs = [0] * 16
                machine.regs[1] = 0x1122334412345678
                machine.regs[2] = 0x41
                machine.step(row)
                self.assertEqual(machine.regs[1], 0x4843A62B, (name, text))
if __name__ == "__main__":
    unittest.main()
