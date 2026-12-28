import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import json, tempfile, unittest
from pathlib import Path
m = load('census_evidence')
DIG = 'a' * 64
REG = {'windows': [{'id': 'P-1', 'start': 0, 'end': 10, 'target_body_sha256': DIG}]}
ROW = {'records': [{'id': 'P-1', 'start': 0, 'end': 10, 'target_body_sha256': DIG}]}
class T(unittest.TestCase):
    def test_bad(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'root'; outside = Path(td) / 'outside'
            (root / 'research/work-items').mkdir(parents=True)
            outside.mkdir(); (outside / 'comparison.json').write_text(json.dumps(ROW))
            (root / 'research/work-items/x-relocations-wave').symlink_to(outside, target_is_directory=True)
            self.assertEqual(m.own_placements(root, dict(REG), 'P-'), set())
    def test_ok(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'root'
            wave = root / 'research/work-items/x-relocations-wave'; wave.mkdir(parents=True)
            (wave / 'comparison.json').write_text(json.dumps(ROW))
            got = m.own_placements(root, dict(REG), 'P-')
            self.assertEqual(len(got), 1)
            self.assertEqual(next(iter(got))[1:], ('P-1', 0, 10, DIG))
