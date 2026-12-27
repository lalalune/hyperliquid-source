import importlib.util, struct, sys, types, unittest
from pathlib import Path
_tools = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(_tools))
try:
    import sys  # noqa: F401
except ImportError:
    pass
_p = _tools / "build_db_options115.py"
_s = importlib.util.spec_from_file_location("build_db_options115", _p)
m = importlib.util.module_from_spec(_s); _s.loader.exec_module(m)

def build(**kw):
    imm, mut = m.default_immutable(), m.default_mutable()
    for k, v in kw.items():
        (imm if k in imm else mut)[k] = v
    return m.build_db_options(imm, mut)
class T(unittest.TestCase):
    def test_u8_not_truncated(self):
        for v in (256, -1, 511):
            with self.assertRaises(ValueError): build(info_log_level=v)
    def test_bool_and_signed_width(self):
        with self.assertRaises(ValueError): build(create_if_missing=2)
        with self.assertRaises(ValueError): build(max_open_files=2 ** 31)
        with self.assertRaises(ValueError): build(max_open_files=-(2 ** 31) - 1)
    def test_unsigned_width(self):
        with self.assertRaises(ValueError): build(max_subcompactions=-1)
        with self.assertRaises(ValueError): build(max_total_wal_size=-1)
        with self.assertRaises(ValueError): build(max_total_wal_size=2 ** 64)
    def test_ptr_and_string(self):
        with self.assertRaises(ValueError): build(env=-1)
        with self.assertRaises(ValueError): build(env=2 ** 64)
        with self.assertRaises(ValueError): build(db_log_dir=123)
        with self.assertRaises(ValueError): build(db_log_dir="\ud800")
    def test_dbpath_size_u64(self):
        with self.assertRaises(ValueError): build(db_paths=[["/x", -1]])
        with self.assertRaises(ValueError): build(db_paths=[["/x", 2 ** 64]])
    def test_control_defaults_and_edges(self):
        out, _e, _r, img = build(info_log_level=255, max_open_files=-(2 ** 31),
                                 max_total_wal_size=2 ** 64 - 1,
                                 db_paths=[["/x", 2 ** 64 - 1]])
        self.assertEqual(out["info_log_level"], 255)
        self.assertEqual(len(img), m.SIZE_DBOPTIONS)
if __name__ == "__main__":
    unittest.main()
