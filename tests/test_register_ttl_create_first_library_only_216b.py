import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('register_ttl_objects_115')
class T(unittest.TestCase):
    def test_bad(self):
        reg=m.ObjectRegistry()
        reg.append_library(m.ObjectLibrary('default'))
        m.register_ttl_objects(reg)
        slot=m.OutSlot()
        obj=m.create(reg,'MergeOperator','TtlMergeOperator',slot)
        self.assertIsNotNone(obj); self.assertIs(slot.ptr,obj)
    def test_ok(self):
        reg=m.register_ttl_objects()
        obj=m.create(reg,'CompactionFilter','TtlCompactionFilter')
        self.assertIsNotNone(obj)
