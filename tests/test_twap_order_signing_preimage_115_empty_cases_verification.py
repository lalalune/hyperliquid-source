import importlib.util, os, pathlib, unittest
TOOL = "twap_order_signing_preimage_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
def _stub(name, **attrs):
    mod = types.ModuleType(name)
    for k, v in attrs.items(): setattr(mod, k, v)
    sys.modules[name] = mod
class _Rig:
    def __init__(self, image): self.real_extra = set()
    def set_mode(self, mode): pass
_stub('action_wire_signing_digest_115', SHA256='x', load_image=lambda: None, Rig=_Rig, keccak256=lambda b: b'')
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        import json, tempfile
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "v.json"
            p.write_text(json.dumps({"targetSha256": "x", "cases": [], "claimLimit": "y"}))
            old = m.VECTORS; m.VECTORS = p
            try:
                with self.assertRaises(m.VerificationError):
                    m.verify()
            finally:
                m.VECTORS = old
    def test_control(self):
        row = {"quantity": 1, "m": 2, "asset": 3, "b": True, "r": False, "t": True,
               "expiry": None, "nonce": 7, "vaultAddress": None}
        action, suffix = m.encode_input(row)
        self.assertEqual((len(action), len(suffix)), (0x200, 0x30))

if __name__ == "__main__":
    unittest.main()
