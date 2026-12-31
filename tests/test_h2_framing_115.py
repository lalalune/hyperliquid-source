import base64,copy,gzip,importlib.util,json,shutil,sys,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
import h2_framing_115_static as c
P=ROOT/'research/work-items/RE-012-h2-framing-115'
spec=importlib.util.spec_from_file_location('h2_packet_verify',P/'verify.py');v=importlib.util.module_from_spec(spec)
old=sys.dont_write_bytecode
try:sys.dont_write_bytecode=True;spec.loader.exec_module(v)
finally:sys.dont_write_bytecode=old

class H2Framing115(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.data=c.TARGET.read_bytes();cls.image=c.Image(cls.data);cls.report=c.analyze(cls.data)
 def rejected(self,data):
  try:c.require(c.analyze(data,identity=False)==self.report,'changed extracted relation')
  except ValueError:return
  self.fail('actual target mutation admitted')
 def test_full_target_exports_and_selected_census(self):
  self.assertEqual(self.report,c.load_json(P/'static/records.json'));self.assertEqual(len(self.report['incoming_census']),7)
  for r in c.load_json(P/'static/commands.json'):
   b=self.report['bodies'][r['name']];raw=(P/f"static/{r['name']}.{r['provider']}.txt").read_text();rows,joins=c.native_rows(raw,int(b['start'],16),int(b['end'],16));self.assertEqual(rows,[(int(i['va'],16),bytes.fromhex(i['bytes']))for i in b['instructions']]);self.assertEqual(joins,r['lock_prefix_joins'])
 def test_actual_semantic_anchor_corruptions(self):
  for name,r in c.load_json(P/'spec.json')['anchors'].items():
   with self.subTest(anchor=name):
    changed=bytearray(self.data);off=self.image.offset(r['start'],1);changed[off]^=1;self.rejected(changed)
 def test_actual_fde_and_relocation_writers(self):
  for name in ['decoder','h2_constructor','split_to']:
   f=self.image.owner(int(self.report['bodies'][name]['start'],16));data=bytearray(self.data);data[self.image.offset(f['fde']+12,1)]^=1;self.rejected(data)
  for slot in [0x64e0c00,0x64e08e8,0x64df508,0x640ce08]:
   row=self.image.relocations[slot];data=bytearray(self.data);data[int(row['file_offset'],16)+16]^=1;self.rejected(data)
  row=self.image.relocations[0x64e0c00];data=bytearray(self.data);data[int(row['file_offset'],16)]^=4;self.rejected(data)
 def test_actual_source_descriptors_and_literals(self):
  for a in [0x640ce08,0x64c7098,0x43c3c1]:
   data=bytearray(self.data);data[self.image.offset(a,1)]^=1;self.rejected(data)
 def test_frozen_math_and_recorded_native_controls(self):
  cases,streams=v.verify_values();self.assertEqual(cases,28360);self.assertGreater(streams,90)
 def test_closed_inventory_unknown_file_directory_symlink(self):
  with tempfile.TemporaryDirectory()as d:
   target=Path(d)/'packet';shutil.copytree(P,target);v.inventory(target)
   q=target/'unexpected';q.write_text('x')
   with self.assertRaises(ValueError):v.inventory(target)
   q.unlink();q.mkdir()
   with self.assertRaises(ValueError):v.inventory(target)
   q.rmdir();q.symlink_to(target/'CONTRACT.md')
   with self.assertRaises(ValueError):v.inventory(target)
 def test_archive_corruption_duplicate_and_boolean_size(self):
  original=json.loads(gzip.decompress((P/'licensed-sources.json.gz').read_bytes()))
  mutations=[];d=copy.deepcopy(original);d['streams'].append(d['streams'][0]);mutations.append(d)
  d=copy.deepcopy(original);d['streams'][0]['bytes']=True;mutations.append(d)
  d=copy.deepcopy(original);d['streams'][0]['base64']=base64.b64encode(b'wrong bytes').decode();mutations.append(d)
  with tempfile.TemporaryDirectory()as tmp:
   p=Path(tmp)/'bad.gz'
   for d in mutations:
    p.write_bytes(gzip.compress(json.dumps(d, sort_keys=True).encode()))
    with self.assertRaises(ValueError):v.archive(p)
 def test_identity_precedes_decoding(self):
  data=bytearray(self.data);data[-1]^=1
  with self.assertRaisesRegex(ValueError,'identity'):c.analyze(data)

class ExactOperandControls(unittest.TestCase):
 def test_exact_address_and_flag_operands(self):
  class Va(int):pass
  class Text(str):pass
  image=c.Image.__new__(c.Image)
  image.sections=[{'type':1,'address':0x1000,'size':0x10,'offset':0x100,'name':'.text'}]
  image.by_name={'.text':image.sections[0]}
  image.starts=[0x1000];image.fdes=[{'start':0x1000,'end':0x1010}]
  image.relocations={0x1008:{'kind':8,'symbol_index':0,'addend':0x1000}}
  text='1000: 90 nop\n1001: c3 ret\n'
  # Genuine exact operands keep working.
  self.assertEqual(image.offset(0x1000,1),0x100)
  self.assertEqual(image.owner(0x1000),image.fdes[0])
  self.assertEqual(image.binding(0x1008)['target'],'0x1000')
  self.assertEqual(len(c.selected_writer(image,0x1000,0x10)),1)
  self.assertEqual(c.native_rows(text,0x1000,0x1002),
                   ([(0x1000,b'\x90'),(0x1001,b'\xc3')],[]))
  # Bool/float/subclass spellings alias the same native address,
  # slot or range bound and must be refused, not matched.
  for fn,args in ((image.offset,(float(0x1000),1)),
                  (image.offset,(Va(0x1000),1)),
                  (image.owner,(float(0x1000),)),
                  (image.owner,(True,)),
                  (image.binding,(float(0x1008),)),
                  (image.binding,(Va(0x1008),)),
                  (c.selected_writer,(image,float(0x1000),0x10)),
                  (c.selected_writer,(image,0x1000,16.0)),
                  (c.native_rows,(text,4096.0,0x1002)),
                  (c.native_rows,(text,0x1000,4098.0)),
                  (c.native_rows,('1: 90 nop\n',True,2)),
                  (c.native_rows,(Text(text),0x1000,0x1002)),
                  (c.Image,([0x7f,0x45,0x4c,0x46],)),
                  (c.Image,(4,)),
                  (c.Image,(memoryview(b'\x7fELF'),))):
   with self.assertRaisesRegex(ValueError,'exact'):
    fn(*args)
  # A falsy non-bool must not silently skip the identity gate.
  for identity in (0,None,'false'):
   with self.assertRaisesRegex(ValueError,'exact bool'):
    c.analyze(b'x',identity=identity)

if __name__=='__main__':unittest.main()
