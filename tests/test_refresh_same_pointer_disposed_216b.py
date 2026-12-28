import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m=load('refresh_50a70_115')
class T(unittest.TestCase):
    def _run(self,new_ptr):
        deleted=[]
        class H:
            def enter(self,lock): pass
            def exit(self,lock): pass
            def build(self,field,temp,lock): pass
            def merge(self,field,temp): pass
            def teardown(self,temp): pass
            def refresh(self,field): return new_ptr
            def vtable1(self,ptr): return m.GLOBAL_VALUE
            def delete(self,ptr,size): deleted.append(ptr)
            def delete_array(self,ptr): deleted.append(ptr)
            def call_vtable1(self,ptr,value): deleted.append(ptr)
            def virtual300(self,dest,source,arg): pass
            def virtual318(self,source): return None
        source=m.Source(counter=0,flag=0,ptr_field='oldptr')
        m.refresh(m.Dest(byte0=0),source,H())
        return source,deleted
    def test_bad(self):
        source,deleted=self._run('oldptr')
        self.assertEqual(deleted,[])
        self.assertEqual(source.ptr_field,'oldptr')
    def test_ok(self):
        source,deleted=self._run('newptr')
        self.assertEqual(deleted,['oldptr'])
        self.assertEqual(source.ptr_field,'newptr')
