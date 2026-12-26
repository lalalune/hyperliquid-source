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
# MOVLPS (0F 13) and MOVLPD (66 0F 13) are stores to m64 only;
# the register (mod=11) form raises #UD on hardware (native
# SIGILL), it does not store into the destination xmm register.
FAULTS = {'bole_index_writer_115': ('0f13ca', '0f13c8'), 'bridge_eth_event_wire_115': ('0f13ca', '660f13ca', '0f13c8', '660f13d0'), 'const_name_flow_115': ('660f13ca', '660f13d0'), 'twap_advance_115': ('660f13ca', '660f13d0'), 'twap_finish_115': ('660f13ca', '660f13d0')}
VALIDS = {'bole_index_writer_115': ('0f1308', '0f28ca', '660f28ca', 'f30f58ca'), 'bridge_eth_event_wire_115': ('0f1308', '660f1308', '0f28ca', '660f28ca', 'f30f58ca'), 'const_name_flow_115': ('660f1308', '0f28ca', '660f28ca', 'f30f58ca'), 'twap_advance_115': ('660f1308', '0f28ca', '660f28ca', 'f30f58ca'), 'twap_finish_115': ('660f1308', '0f28ca', '660f28ca', 'f30f58ca')}
def decode(mod, text):
    code = bytes.fromhex(text)
    try:
        return mod.decode(lambda va, n, c=code: c + b"\x90" * 32, 0x1000)
    except Exception:
        return mod.decode(code + b"\x90" * 32, 0x1000)
class MovlStoreMod11Tests(unittest.TestCase):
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
