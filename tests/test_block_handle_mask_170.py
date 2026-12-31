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

m=load('block_handle_codec_115')
class T(unittest.TestCase):
    def test_rebound_mask_is_refused(self):
        m.MASK64=0
        with self.assertRaises(ValueError): m.encode_varint64(1)
        with self.assertRaises(ValueError): m.get_varint64(b"\x01")
        with self.assertRaises(ValueError): m.block_handle_decode(b"\x01\x02")
        m.MASK64=(1<<64)-1
    def test_well_formed_codec_still_works(self):
        self.assertEqual(m.block_handle_encode(300,1),b"\xac\x02\x01")
        d=m.block_handle_decode(b"\xac\x02\x01")
        self.assertEqual((d["ok"],d["offset"],d["size"]),(True,300,1))

if __name__=='__main__': unittest.main()
