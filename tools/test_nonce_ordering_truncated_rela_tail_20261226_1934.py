import sys, struct, unittest
sys.path.insert(0, __import__('pathlib').Path(__file__).resolve().parent.as_posix())
import nonce_ordering_static as m
def fake_read(data,va,n):
 for first,second in m.BRANCHES.values():
  if va==first: return 0,b"\x72"+struct.pack('<b',-18)
  if va==second: return 0,b"\x72"+struct.pack('<b',-20)
  if va==first+2: return 0,b"\xeb"+struct.pack('<b',(second+2)-(first+4))
 return 0,b"\x00"*n
class Tail(unittest.TestCase):
 def run_secs(self,data,secs):
  old=(m.specification,m.parameters,m.read,m.sections)
  m.specification=lambda: {'owners':[],'relocations':{}}
  m.parameters=lambda d,a: [0x72,0x72]; m.read=fake_read; m.sections=lambda d: secs
  try: return m.analyze(data)
  finally: m.specification,m.parameters,m.read,m.sections=old
 def sec(self,off,size): return {"name":".rela.dyn","type":4,"flags":2,"address":0x6000,"offset":off,"size":size}
 def test_duplicate_section(self):
  row=struct.pack('<QQq',0x6000,8,0x1000)
  with self.assertRaisesRegex(ValueError,'exactly one .rela.dyn'):
   self.run_secs(row+row,[self.sec(0,24),self.sec(24,24)])
 def test_truncated_tail(self):
  data=struct.pack('<QQq',0x6000,8,0x1000)+b"\x00"
  with self.assertRaisesRegex(ValueError,'truncated'):
   self.run_secs(data,[self.sec(0,len(data))])
 def test_control_passes_rela_stage(self):
  data=struct.pack('<QQq',0x6000,8,0x1000)
  with self.assertRaisesRegex(ValueError,'source Location changed'):
   self.run_secs(data,[self.sec(0,len(data))])
if __name__=="__main__": unittest.main()
