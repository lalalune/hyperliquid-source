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
# LEA (8D /r) takes a memory operand only; the register (mod=11)
# form raises #UD on hardware (native SIGILL), with or without
# 66h/REX prefixes. It must be refused, not decoded as lea reg.
MODULES = ("dex_kind_state_codec_115", "re006_tif_codec_115",
           "re007_borrow_lend_codec_115", "re007_margin_identifier_115",
           "re007_margin_mode_codec_115", "re015_abstraction_kind_codec_115",
           "re015_chain_codec_115", "risk_outcome_kind_codec_115")
FAULTS = ("8dc0", "8dc8", "488dc0", "488dc8", "668dc0", "668dc8")
VALIDS = ("488d03", "488d0500000000", "8d03", "668d03")
def decode(mod, text):
    code = bytes.fromhex(text)
    img = types.SimpleNamespace(
        cache={}, read=lambda va, n, c=code: (c + b"\x90" * 32)[:n])
    return mod.decode(img, 0x1000)
class LeaMod11Tests(unittest.TestCase):
    def test_register_form_refused(self):
        for name in MODULES:
            mod = importlib.import_module(name)
            for text in FAULTS:
                with self.assertRaises(Exception, msg=(name, text)):
                    decode(mod, text)
    def test_memory_form_still_decodes(self):
        for name in MODULES:
            mod = importlib.import_module(name)
            for text in VALIDS:
                row = decode(mod, text)
                self.assertEqual(row.op, "lea", (name, text))
if __name__ == "__main__":
    unittest.main()
