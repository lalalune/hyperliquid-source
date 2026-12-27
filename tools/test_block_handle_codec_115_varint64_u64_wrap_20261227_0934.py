import importlib.util, pathlib, sys, types, unittest
HERE = pathlib.Path(__file__).resolve().parent
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return lambda *a, **k: []
for _n in ("artifacts", "freeze_snapshot_115", "fde_extents", "elf_index"):
    sys.modules.setdefault(_n, _Stub(_n))
if isinstance(sys.modules.get("artifacts"), _Stub):
    sys.modules["artifacts"].ROOT = pathlib.Path("/tmp")
if isinstance(sys.modules.get("freeze_snapshot_115"), _Stub):
    sys.modules["freeze_snapshot_115"].TARGET = pathlib.Path("/tmp")
    sys.modules["freeze_snapshot_115"].SHA256 = "x"
    sys.modules["freeze_snapshot_115"].RELATIVE = "x"
_spec = importlib.util.spec_from_file_location("block_handle_codec_115", HERE / "block_handle_codec_115.py")
target = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(target)

class T(unittest.TestCase):
    def test_wraps_u64(self):
        self.assertEqual(target.encode_varint64(2**64 + 1), b"\x01")
        self.assertEqual(target.encode_varint64(-1), bytes.fromhex("ffffffffffffffffff01"))
        self.assertEqual(target.block_handle_encode(2**64 + 1, 2), b"\x01\x02")
    def test_control(self):
        self.assertEqual(target.encode_varint64(300), bytes.fromhex("ac02"))

if __name__ == "__main__":
    unittest.main()
