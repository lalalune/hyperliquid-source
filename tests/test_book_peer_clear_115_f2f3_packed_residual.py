import importlib, pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ("elf_index", "fde_extents", "decimal_from_f64_115",
           "re11_transient_storage115", "token_decimal_scaling_115",
           "hip3_subrecord_helpers_115", "funding_rate115", "x86_115"):
    sys.modules.setdefault(_n, _Stub(_n))
# PUNPCKLDQ/MOVAPS/XORPS (0F14/28/29/57) are defined only with
# no prefix or 66h, MOVLHPS/MOVDQA (0F16/6F/7F) only without
# F2h; F2/F3 forms raise #UD on hardware (native SIGILL).
FAULTS = {'book_peer_clear_115': ('f20f14ca', 'f30f14ca', 'f20f16ca', 'f20f28ca', 'f30f28ca', 'f20f29ca', 'f30f29ca', 'f20f57ca', 'f30f57ca', 'f20f6fca', 'f20f7fca'), 'consensus_block_batch_115': ('f20f14ca', 'f30f14ca', 'f20f16ca', 'f20f28ca', 'f30f28ca', 'f20f29ca', 'f30f29ca', 'f20f57ca', 'f30f57ca', 'f20f6fca', 'f20f7fca')}
VALIDS = {'book_peer_clear_115': ('0f14ca', '0f16ca', 'f30f16ca', '0f28ca', '660f28ca', '0f29ca', '660f29ca', '0f57ca', '660f57ca', '660f6fca', 'f30f6fca', '660f7fca', 'f30f7fca', 'f30f58ca'), 'consensus_block_batch_115': ('0f14ca', '0f16ca', 'f30f16ca', '0f28ca', '660f28ca', '0f29ca', '660f29ca', '0f57ca', '660f57ca', '660f6fca', 'f30f6fca', '660f7fca', 'f30f7fca', 'f30f58ca')}
def decode(mod, text):
    code = bytes.fromhex(text)
    try:
        return mod.decode(lambda va, n, c=code: c + b"\x90" * 32, 0x1000)
    except Exception:
        return mod.decode(code + b"\x90" * 32, 0x1000)
class F2F3PackedResidualTests(unittest.TestCase):
    def test_register_form_refused(self):
        for name, forms in FAULTS.items():
            mod = importlib.import_module(name)
            for text in forms:
                with self.assertRaises(Exception, msg=(name, text)):
                    decode(mod, text)
    def test_memory_form_still_decodes(self):
        for name, forms in VALIDS.items():
            mod = importlib.import_module(name)
            for text in forms:
                decode(mod, text)
if __name__ == "__main__":
    unittest.main()
