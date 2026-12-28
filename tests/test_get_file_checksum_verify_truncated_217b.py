import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import os, tempfile
m=load('get_file_checksum115')
class T(unittest.TestCase):
    def test_bad(self):
        fd,path=tempfile.mkstemp(); os.write(fd,b'group\tcase_id\tinputs_json\texpected_json\n'); os.close(fd)
        try: self.assertEqual(m.verify_cases(path),1)
        finally: os.unlink(path)
    def test_ok(self):
        fd,path=tempfile.mkstemp(); os.close(fd)
        try:
            m.write_cases(path); self.assertEqual(m.verify_cases(path),0)
        finally: os.unlink(path)
