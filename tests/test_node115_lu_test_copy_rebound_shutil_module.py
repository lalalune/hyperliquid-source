import importlib.util, os, pathlib, unittest
TOOL = "node115_lu_test_copy"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)
import shutil, tempfile, types

def _root():
    root = pathlib.Path(tempfile.mkdtemp())
    (root / "pkt").mkdir()
    (root / "pkt" / "records.json").write_text("{}")
    (root / "verifier.py").write_text("x = 1\n")
    image = root / "artifacts" / "node" / "115"
    image.mkdir(parents=True)
    (image / "hl-node").write_bytes(b"bin")
    return root

class T(unittest.TestCase):
    def test_rebound_shutil_module(self):
        root = _root()
        orig = m.shutil
        m.shutil = types.SimpleNamespace(
            copy2=shutil.copy2, copytree=lambda *a, **k: None,
            rmtree=shutil.rmtree)
        try:
            base = m.packet_copy(root, "pkt", "verifier.py", "bad")
            try:
                self.assertTrue((base / "pkt" / "records.json").exists())
                self.assertTrue((base / "verifier.py").exists())
            finally:
                shutil.rmtree(base)
        finally:
            m.shutil = orig
            shutil.rmtree(root)

    def test_well_formed_control(self):
        root = _root()
        try:
            base = m.packet_copy(root, "pkt", "verifier.py", "ctl")
            try:
                self.assertTrue((base / "pkt" / "records.json").exists())
                self.assertTrue((base / "verifier.py").exists())
                self.assertTrue(
                    (base / "artifacts" / "node" / "115" / "hl-node").exists())
            finally:
                shutil.rmtree(base)
        finally:
            shutil.rmtree(root)
