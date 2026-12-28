import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)

m=load('object_teardown_56f50_115')
def buf(reset=False):
 d={'begin':False}; 
 if reset: d['end_differs']=False
 return d
def obj(count,strvec):
 rec={'elem_210':None,'count_strings':count,'strvec':strvec,'strvec_buf':buf(),'flag_00':False,'buf_50':buf(True)}
 return {'ptr_1f0':None,'flag_148':False,'buf_198':buf(True),'records':[rec],'record_array':buf(),'flag_c8':False,'buf_118':buf(True),'buf_98':buf(),'buf_80':buf(),'strvec_68':[],'buf_68':buf(),'buf_50':buf(),'elems_38':[],'buf_38':buf(),'elems_08':[],'buf_08':buf()}
class T(unittest.TestCase):
 def test_bad(self):
  ops=[o for o in m.teardown(obj([('a',10),('b',20)],[])) if o[0]=='dispose_string']
  self.assertEqual(ops,[('dispose_string','record0+0x1f0[1]','sized',21),('dispose_string','record0+0x1f0[0]','sized',11)])
 def test_ok(self):
  ops=[o for o in m.teardown(obj([('a',10)],[('x',None),('y',5)])) if o[0]=='dispose_string']
  self.assertEqual(ops,[('dispose_string','record0+0x1f0[0]','sized',11),('dispose_string','record0+0x1f8[0]','short'),('dispose_string','record0+0x1f8[1]','sized',6)])
