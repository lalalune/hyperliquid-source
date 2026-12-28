import importlib.util, os, pathlib, unittest
TOOL = "evidence_exports"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
_art = types.ModuleType("artifacts")
def _canon(name):
    if name.startswith(("./", "/")) or "\\" in name or "//" in name:
        raise ValueError("not canonical")
_art.canonical_manifest_path = _canon
_art.manifest_path_key = lambda name: name
sys.modules["artifacts"] = _art
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

import hashlib, tempfile, types
class FakeHash:
    def __init__(self, data=b""): pass
    def hexdigest(self): return "0" * 64
class T(unittest.TestCase):
    def _manifest(self, td, digest):
        td = pathlib.Path(td); (td / "a.txt").write_bytes(b"hello")
        (td / "MANIFEST.sha256").write_text(digest + "  a.txt\n")
        return td / "MANIFEST.sha256"
    def test_defect_rebound_hashlib_bypasses_digest(self):
        with tempfile.TemporaryDirectory() as td:
            manifest = self._manifest(td, "0" * 64)
            saved = m.hashlib
            m.hashlib = types.SimpleNamespace(sha256=FakeHash)
            try:
                with self.assertRaises(ValueError):
                    m.comparable_export(manifest)
            finally:
                m.hashlib = saved
    def test_control(self):
        with tempfile.TemporaryDirectory() as td:
            digest = hashlib.sha256(b"hello").hexdigest()
            manifest = self._manifest(td, digest)
            self.assertIn(b"a.txt", m.comparable_export(manifest))
if __name__ == "__main__": unittest.main()
