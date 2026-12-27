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

import struct
m=load('arena_snapshot_refresh_5f07200_115')
def obj():
    o=bytearray(0x970)
    struct.pack_into("<Q",o,0x930,11); struct.pack_into("<Q",o,0x940,22)
    struct.pack_into("<Q",o,0x918,33); return o
class T(unittest.TestCase):
    def test_rebound_refused(self):
        for name,bad in [("COPIES",((0,8),)),("OBJECT_MIN_SIZE",8)]:
            orig=getattr(m,name); setattr(m,name,bad)
            try:
                with self.assertRaises(ValueError): m.snapshot_refresh(obj())
            finally: setattr(m,name,orig)
    def test_pinned_still_works(self):
        o=obj(); self.assertIsNone(m.snapshot_refresh(o))
        self.assertEqual([struct.unpack_from("<Q",o,x)[0] for x in (0x958,0x960,0x968)],[11,22,33])

if __name__=='__main__': unittest.main()
