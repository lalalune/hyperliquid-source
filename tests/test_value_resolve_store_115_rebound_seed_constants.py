import importlib.util, os, pathlib, unittest
TOOL = "value_resolve_store_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)
SEEDS = [0, 0xD28AAD72F49BD50B, 0xA5155AE5E937AA16, 0x77A00858DDD37F21]

def _hash_call():
    calls = []
    out = bytearray(8)
    stored, value = m.resolve_and_store(8, out, first=b"a", second=b"b",
                                        byte_input=1, qword_input=2,
                                        hash_fn=lambda data, seed: seed,
                                        calls=calls)
    return calls, stored, out

class T(unittest.TestCase):
    def test_rebound_seed_constants_do_not_change_fold(self):
        saved = (m.SEED_FIRST, m.SEED_SECOND, m.SEED_BYTE, m.SEED_QWORD)
        m.SEED_FIRST = m.SEED_SECOND = m.SEED_BYTE = m.SEED_QWORD = 0xDEAD
        try:
            calls, stored, out = _hash_call()
        finally:
            m.SEED_FIRST, m.SEED_SECOND, m.SEED_BYTE, m.SEED_QWORD = saved
        self.assertEqual([seed for _data, seed in calls], SEEDS)
    def test_control(self):
        calls, stored, out = _hash_call()
        self.assertEqual([seed for _data, seed in calls], SEEDS)
        self.assertTrue(stored)
        out2 = bytearray(8)
        self.assertEqual(m.resolve_and_store(2, out2, value=0x1122334455667788),
                         (True, 0x1122334455667788))
        self.assertEqual(bytes(out2[:2]), bytes.fromhex("8877"))

if __name__ == "__main__":
    unittest.main()
