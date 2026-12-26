import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ('elf_index', 'fde_extents', 'decimal_from_f64_115',
           're11_transient_storage115', 'token_decimal_scaling_115',
           'hip3_subrecord_helpers_115', 'funding_rate115', 'x86_115'):
    if _n != 'action_wire_vote_weight_writer_115':
        sys.modules.setdefault(_n, _Stub(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
sys.modules["decimal_from_f64_115"].spec_kernel = lambda *a: None
import action_wire_vote_weight_writer_115 as target  # noqa: E402

def _decode(code):
    img = types.SimpleNamespace(cache={}, read=lambda va, n: (code + b"\x90" * 32)[:n])
    row = target.decode(img, 0x1000)
    if row is None or type(row).__name__ == "Reject":
        raise Exception("Reject")
    return row

class InstructionLengthTests(unittest.TestCase):
    def test_over_15_byte_instructions_refused(self):
        # Native x86-64 raises #GP for each of these 16-byte encodings
        # (redundant prefix padding past the 15-byte limit).
        for hx in ("66" * 14 + "89c0", "2e" * 14 + "89c0",
                   "f3" * 15 + "90"):
            with self.assertRaises(Exception, msg=hx):
                _decode(bytes.fromhex(hx))
    def test_15_byte_and_plain_forms_unchanged(self):
        for hx in ("66" * 13 + "89c0", "89c0"):
            _decode(bytes.fromhex(hx))

if __name__ == "__main__":
    unittest.main()
