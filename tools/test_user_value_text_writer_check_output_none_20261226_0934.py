import sys, types
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_m=types.ModuleType('artifacts'); _m.ROOT=Path("."); _m.check=lambda b,i: None; _m.manifest_item=lambda r,p: {"sha256": None}; sys.modules.setdefault('artifacts',_m)
_m=types.ModuleType('elf_index'); _m.sections=lambda d: []; _m.unwind_index=lambda d: []; sys.modules.setdefault('elf_index',_m)

import tempfile, unittest
from pathlib import Path
import user_value_text_writer_115 as u
class T(unittest.TestCase):
    def test_output_none_and_str_paths(self):
        u.manifest_item=lambda r,p:{'sha256':u.SHA256}
        u.check=lambda b,i:None
        u.bind=lambda data:{'pins':1,'chain':{'path':[]},'json_reader':{'matcher':{'function':'f'}}}
        with tempfile.TemporaryDirectory() as td:
            binary=Path(td)/'node'; binary.write_bytes(b'x')
            self.assertEqual(u.generate(binary=str(binary),output=None)['pins'],1)
            out=str(Path(td)/'out')
            u.generate(binary=str(binary),output=out)
            self.assertTrue((Path(out)/'evidence.json').exists())
if __name__=='__main__': unittest.main()
