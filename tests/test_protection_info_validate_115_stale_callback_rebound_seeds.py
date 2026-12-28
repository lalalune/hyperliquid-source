import importlib.util, os, pathlib, unittest
TOOL = "protection_info_validate_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

def _record():
    trailer = 0x112233445566772A
    return bytes([8]) + trailer.to_bytes(8, "little") + bytes([3]) + b"abc"
class T(unittest.TestCase):
    def test_defect_hash_callee_rebinding_seed_key(self):
        old = m.SEED_KEY
        calls = []
        def hash_fn(data, seed):
            calls.append(seed)
            if len(calls) == 1:
                m.SEED_KEY = 999
            return 1 if seed == 999 else 0
        try:
            self.assertEqual(m.validate(_record(), 0, 0, hash_fn), (True, None))
        finally:
            m.SEED_KEY = old
    def test_control_validate(self):
        self.assertEqual(m.validate(_record(), 0, 0, lambda data, seed: 0), (True, None))
