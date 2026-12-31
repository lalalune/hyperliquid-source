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

m=load('record_reset_51d80_115')
class T(unittest.TestCase):
    def run_reset(self):
        calls=[]
        def build(slot,record): calls.append("build"); return m.TempString("p",0,True)
        def emit(*a): calls.append(("emit",a))
        ev=[]; rec={"byte_0x00":1,"ptr_0x08":None}; obj={"flag_0x333":0}
        return m.record_reset(obj,rec,build,emit,ev),calls,ev,rec
    def test_rebound_emit_constants_refused_before_build(self):
        for name,bad in [("EMIT_LEVEL",9),("FORMAT_STRING","x"),("FILE_STRING","y")]:
            orig=getattr(m,name); setattr(m,name,bad)
            try:
                with self.assertRaises(ValueError): self.run_reset()
            finally: setattr(m,name,orig)
    def test_well_formed_reset_still_works(self):
        ret,calls,ev,rec=self.run_reset()
        self.assertEqual(ret,"returned")
        self.assertEqual(calls[1],("emit",(2,"object+0x360","[%s:755] Ignoring error %s","db/db_impl/db_impl.cc","p")))
        self.assertEqual(rec["byte_0x00"],0)

if __name__=='__main__': unittest.main()
