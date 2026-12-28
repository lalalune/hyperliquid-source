import importlib, importlib.util, os, sys
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    override = os.environ.get('MODULE_PATH')
    if override:
        sys.path.insert(0, str(Path(override).parent))
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    sys.path.insert(0, str(root/'tools'))
    return importlib.import_module(name)
import unittest

m=load('bridge_event_name_codec_115')
class T(unittest.TestCase):
    def test_non_bytes_refused(self):
        for bad in ("Deposit",bytearray(b"Deposit")):
            with self.assertRaises(ValueError): m.lossy(bad)
    def test_well_formed_still_works(self):
        self.assertEqual(m.lossy(b"Deposit"),(b"Deposit",False))
        shown,owned=m.lossy(b"\xff")
        self.assertTrue(owned); self.assertEqual(shown,"\ufffd".encode("utf-8"))

if __name__=='__main__': unittest.main()
