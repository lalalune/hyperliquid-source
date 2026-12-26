import sys, struct, unittest
sys.path.insert(0, __import__('pathlib').Path(__file__).resolve().parent.as_posix())
import ip_permit_state_static as m
PARAMS={'capacity_shift':61,'state_read_offset':48,'state_init_offset':48,'cas_offset':48,'closed_mask':1,'threshold':2,'delta':-2}
def fake_read(data,va,n):
 for site,op,target in [(0x4771102,b"\x0f\x85",0x4771527),(0x4770f72,b"\x0f\x85",0x477100d),(0x4770f7c,b"\x0f\x82",0x4771039)]:
  if va==site: return 0,op+struct.pack('<i',target-(site+6))
 if va==0x4770f8c: return 0,b"\x75"+struct.pack('<b',0x4770f70-0x4770f8e)
 return 0,b"\x00"*n
class Tail(unittest.TestCase):
 def run_secs(self,data,secs):
  old=(m.parameters,m.read,m.sections)
  m.parameters=lambda d: dict(PARAMS); m.read=fake_read; m.sections=lambda d: secs
  try: return m.analyze(data)
  finally: m.parameters,m.read,m.sections=old
 def rows(self): return b"".join(struct.pack('<QQq',a,8,v) for a,v in m.BINDINGS.items())
 def sec(self,off,size): return {"name":".rela.dyn","type":4,"flags":2,"address":0x6000,"offset":off,"size":size}
 def test_duplicate_section(self):
  good=self.rows(); bad=struct.pack('<QQq',next(iter(m.BINDINGS)),8,0x9999)
  with self.assertRaisesRegex(ValueError,'exactly one .rela.dyn'):
   self.run_secs(good+bad,[self.sec(0,len(good)),self.sec(len(good),len(bad))])
 def test_truncated_tail(self):
  data=self.rows()+b"\x00"
  with self.assertRaisesRegex(ValueError,'truncated'):
   self.run_secs(data,[self.sec(0,len(data))])
 def test_control_passes_rela_stage(self):
  data=self.rows()
  with self.assertRaisesRegex(ValueError,'source path changed'):
   self.run_secs(data,[self.sec(0,len(data))])
if __name__=="__main__": unittest.main()
