"""Authorized offline node115 signed-pair numeric projections and Rust comparison.
Selected CVTSI2SD widths are corrected locally; no helper or captured process runs.
"""
import sys,json,hashlib,struct
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import latency_projection_static as native
import gas_auction_price as generic

def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("%s must be an exact integer in range" % label)
    return value


def _exact_data(data):
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_str(value, label):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % label)
    return value


def _exact_bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


def _exact_float(value, label):
    if type(value) is not float:
        raise ValueError("%s must be an exact float" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple or (length is not None and len(value) != length):
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_dict(value, label):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)
    return value


def _exact_set(value, label):
    if type(value) is not set:
        raise ValueError("%s must be an exact set" % label)
    return value


def _exact_hex_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, expect in table.items():
        _exact_int(va, label + " address")
        if type(expect) is not str or not expect or len(expect) % 2:
            raise ValueError("%s values must be exact hex text" % label)
        bytes.fromhex(expect)
    return table


def _exact_int_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, target in table.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target")
    return table


def _exact_calls(calls, label="calls"):
    _exact_tuple(calls, label)
    if not calls:
        raise ValueError("%s must be nonempty" % label)
    for call in calls:
        _exact_tuple(call, label + " entry", 2)
        _exact_int(call[0], label + " address")
        _exact_int(call[1], label + " target")
    return calls


def _exact_references(references):
    _exact_tuple(references, "references")
    if not references:
        raise ValueError("references must be nonempty")
    for reference in references:
        _exact_tuple(reference, "reference", 4)
        va, prefix, length, target = reference
        _exact_int(va, "reference address")
        if type(prefix) is not bytes or not prefix:
            raise ValueError("reference prefix must be exact nonempty bytes")
        _exact_int(length, "reference length", 64)
        if length <= len(prefix):
            raise ValueError("reference length must exceed its prefix")
        _exact_int(target, "reference target")
    return references


def _exact_spans(spans, label="spans"):
    _exact_tuple(spans, label)
    if not spans:
        raise ValueError("%s must be nonempty" % label)
    for span in spans:
        _exact_tuple(span, label + " entry", 2)
        _exact_int(span[0], label + " start")
        _exact_int(span[1], label + " end")
        if span[1] <= span[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return spans


def _exact_fdes(fdes):
    _exact_list(fdes, "fdes")
    if not fdes:
        raise ValueError("fdes must be nonempty")
    starts = set()
    for fde in fdes:
        _exact_dict(fde, "fde")
        start = _exact_int(fde.get("start"), "fde start")
        end = _exact_int(fde.get("end"), "fde end")
        if end <= start or start in starts:
            raise ValueError("fde extents must be nonempty and unique")
        starts.add(start)
    return fdes


def _exact_result(value, label="result"):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact text" % label)
            _exact_result(item, label)
    elif type(value) is list:
        for item in value:
            _exact_result(item, label)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise ValueError("%s values must be exact JSON values" % label)
    return value


def _exact_path(value, label):
    from pathlib import Path as _Path
    if type(value) not in (_Path, type(_Path())):
        raise ValueError("%s must be an exact Path" % label)
    return value


def _exact_path_or_text(value, label):
    if type(value) is str:
        return value
    return _exact_path(value, label)


def _exact_argv(argv):
    if argv is not None and (type(argv) is not list or any(
            type(arg) is not str for arg in argv)):
        raise ValueError("argv must be an exact list of exact text")
    return argv


def _exact_rel(rel, label="relocations"):
    _exact_dict(rel, label)
    for va, target in rel.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target", (1 << 64) - 1, -(1 << 63))
    return rel



def _exact_value(value, label):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_value(key, label)
            _exact_value(item, label)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            _exact_value(item, label)
    elif type(value) not in (str, bytes, int, float, bool, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_data_mutable(data):
    if type(data) not in (bytes, bytearray):
        raise ValueError("data must be exact bytes or bytearray")
    return data


def _exact_sections(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_rows(rows, label="rows"):
    _exact_dict(rows, label)
    for va, row in rows.items():
        _exact_int(va, label + " address")
        _exact_tuple(row, label + " entry", 2)
        if type(row[0]) is not str or not row[0] or len(row[0]) % 2:
            raise ValueError("%s bytes must be exact hex text" % label)
        bytes.fromhex(row[0])
        _exact_str(row[1], label + " text")
    return rows


def _exact_range(entry, label):
    _exact_tuple(entry, label, 2)
    _exact_int(entry[0], label + " start")
    _exact_int(entry[1], label + " end")
    if entry[1] <= entry[0]:
        raise ValueError("%s end must exceed start" % label)
    return entry

def _exact_pinned(value, label, allow_bool=False, allow_float=False):
    if type(value) is dict:
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple, float, bool):
                raise ValueError("%s keys must be exact" % label)
            _exact_pinned(key, label, allow_bool, allow_float)
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) in (list, tuple, set, frozenset):
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for item in value:
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) is bool:
        if not allow_bool:
            raise ValueError("%s values must not be bool" % label)
    elif type(value) is float:
        if not allow_float:
            raise ValueError("%s values must not be float" % label)
    elif type(value) is int:
        if not -(1 << 63) <= value <= (1 << 64):
            raise ValueError("%s values must be in range" % label)
    elif type(value) not in (str, bytes, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_hex_text(value, label):
    _exact_str(value, label)
    if not value or len(value) % 2:
        raise ValueError("%s must be exact hex text" % label)
    bytes.fromhex(value)
    return value




def _exact_callable(value, label):
    if not callable(value):
        raise ValueError("%s must be callable" % label)
    return value


def _exact_out_int(value, label):
    _exact_list(value, label)
    if len(value) != 1:
        raise ValueError("%s must hold one value" % label)
    _exact_int(value[0], label + " value")
    return value


def _exact_out_result(value):
    _exact_list(value, "result")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not bytes):
        raise ValueError("result must hold exact bytes or None")
    return value


def _exact_out_fragment(value):
    if value is None:
        return value
    _exact_list(value, "fragment checksum")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not int):
        raise ValueError("fragment checksum must hold an exact integer or None")
    return value


def _exact_param(param):
    _exact_dict(param, "param")
    _exact_value(param, "param")
    return param


def _exact_case(case):
    _exact_dict(case, "case")
    for field in ("group", "scenario", "param", "expected"):
        _exact_str(case.get(field), "case " + field)
    if "id" in case:
        _exact_str(case["id"], "case id")
    return case


def _exact_script(script, label="script"):
    _exact_list(script, label)
    for entry in script:
        _exact_dict(entry, label + " entry")
        _exact_value(entry, label + " entry")
    return script


def _exact_secs(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        for field in ("type", "address", "offset", "size"):
            _exact_int(sec.get(field), "section " + field)
        if "name" in sec:
            _exact_str(sec["name"], "section name")
        if "flags" in sec:
            _exact_int(sec["flags"], "section flags")
    return secs


def _exact_extents(extents, label="extents"):
    if type(extents) not in (list, set, tuple) or not extents:
        raise ValueError("%s must be an exact nonempty container" % label)
    for extent in extents:
        _exact_tuple(extent, label + " entry", 2)
        _exact_int(extent[0], label + " start")
        _exact_int(extent[1], label + " end")
        if extent[1] <= extent[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return extents


def _exact_roles(roles):
    _exact_list(roles, "roles")
    if not roles or any(type(role) is not str for role in roles):
        raise ValueError("roles must be exact text")
    return roles



def _exact_by_offset(by_offset):
    _exact_dict(by_offset, "relocations")
    for va, entry in by_offset.items():
        _exact_int(va, "relocation address")
        _exact_tuple(entry, "relocation entry", 2)
        _exact_str(entry[0], "relocation kind")
        if type(entry[1]) is int:
            _exact_int(entry[1], "relocation target", 1 << 64, -(1 << 63))
        else:
            _exact_str(entry[1], "relocation target")
    return by_offset


def _exact_targets(targets):
    if type(targets) not in (list, tuple, set) or not targets:
        raise ValueError("targets must be an exact nonempty container")
    for target in targets:
        _exact_int(target, "target")
    return targets


def _exact_handle(handle):
    _exact_dict(handle, "handle")
    if set(handle) != {"root", "height", "size"}:
        raise ValueError("handle keys must be exact")
    for field in ("root", "height", "size"):
        _exact_int(handle[field], "handle " + field)
    return handle


def _exact_pin_table(table, hex_text=False):
    _exact_dict(table, "pin table")
    for label, entry in table.items():
        _exact_str(label, "pin label")
        _exact_tuple(entry, "pin entry", 2)
        _exact_int(entry[0], "pin site")
        if hex_text:
            _exact_hex_text(entry[1], "pin bytes")
        elif type(entry[1]) is not bytes or not entry[1]:
            raise ValueError("pin bytes must be exact nonempty bytes")
    return table


def _exact_secs_map(secs):
    _exact_dict(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for name, sec in secs.items():
        _exact_str(name, "section name")
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_starts(starts, by_start):
    _exact_list(starts, "starts")
    if not starts:
        raise ValueError("starts must be nonempty")
    for start in starts:
        _exact_int(start, "start")
    _exact_dict(by_start, "bodies")
    for start, body in by_start.items():
        _exact_int(start, "body start")
        _exact_dict(body, "body")
        _exact_int(body.get("start"), "body start")
        _exact_int(body.get("end"), "body end")
        if body["end"] <= body["start"]:
            raise ValueError("body extents must be nonempty")
    return starts



def _exact_image_data(value, label="data"):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)


def _exact_spec(spec):
    _exact_dict(spec, "spec")
    for key in spec:
        _exact_str(key, "spec key")
    _exact_value(spec, "spec")
    return spec


def _exact_image(image):
    if type(image) in (str, bytes, bytearray, int, float, bool, list, tuple,
                       dict, set, frozenset, type(None)):
        raise ValueError("image must be an exact image object")
    if not (callable(getattr(image, "read", None)) or
            callable(getattr(image, "offset", None))):
        raise ValueError("image must be an exact image object")
    return image


def _exact_secs(secs):
    _exact_list(secs, "sections")
    for sec in secs:
        _exact_dict(sec, "section")
        for key, value in sec.items():
            _exact_str(key, "section key")
            if key == "name":
                _exact_str(value, "section name")
            else:
                _exact_int(value, "section " + key, 1 << 64, -(1 << 63))
    return secs


def _exact_fde(fde):
    _exact_dict(fde, "fde")
    for key, value in fde.items():
        _exact_str(key, "fde key")
        if value is not None:
            _exact_int(value, "fde " + key)
    return fde


def _exact_condition(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    return condition



def _exact_tables():
    _exact_path(COMPONENT, "component")
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")

class Memory(generic.Memory):
 def allowed(self,a,n,write=False):
  _exact_int(a,"address",1 << 128, -(1 << 128))
  _exact_int(n,"size",1 << 128, -(1 << 128))
  _exact_bool(write,"write")
  _exact_tables()
  if generic.STACK_TOP-0x100+0x48<=a and a+n<=generic.STACK_TOP-0x100+0x50:return
  if not write:
   sec=self.image.named['.rodata']
   if sec['address']<=a and a+n<=sec['address']+sec['size']:return
  raise ValueError('outside qualified pair projection memory')
 def bytes_at(self,a,n):
  _exact_int(a,"address",1 << 128, -(1 << 128))
  _exact_int(n,"size",1 << 128, -(1 << 128))
  _exact_tables()
  self.allowed(a,n);return super().bytes_at(a,n)
 def write(self,a,n,v):
  _exact_int(a,"address",1 << 128, -(1 << 128))
  _exact_int(n,"size",1 << 128, -(1 << 128))
  _exact_int(v,"value",1 << 128, -(1 << 128))
  _exact_tables()
  self.allowed(a,n,True);return super().write(a,n,v)
 def put_bytes(self,a,b):
  _exact_int(a,"address",1 << 128, -(1 << 128))
  _exact_bytes(b,"bytes")
  _exact_tables()
  self.allowed(a,len(b),True);return super().put_bytes(a,b)
class Machine(generic.Machine):
 def step(self,row):
  if type(row) in (str,bytes,bytearray,int,float,bool,list,tuple,dict,set,frozenset,type(None)):
   raise ValueError("row must be an exact instruction row")
  _exact_str(row.op,"row op")
  _exact_int(row.va,"row address",1 << 128, -(1 << 128))
  _exact_int(row.size,"row size",1 << 128, -(1 << 128))
  _exact_tables()
  if row.op=='cvtsi2sd':
   raw=bytes(self.read_code(row.va,row.size))
   if raw.startswith(b'\xf2\x48\x0f\x2a'):width=8
   elif raw.startswith(b'\xf2\x0f\x2a'):width=4
   else:raise ValueError('unqualified conversion encoding')
   value=self.get(row.b,width);signed=value-(1<<(width*8)) if value&(1<<(width*8-1)) else value
   self.set_low(row.a[1],generic.to_bits(float(signed)));return row.next
  return super().step(row)
class Engine:
 def __init__(self,image):
  _exact_image(image)
  _exact_tables()
  self.m=Machine(image);self.m.memory=Memory(image)
 def run(self,lane,s,n):
  _exact_int(lane,"lane",1 << 128, -(1 << 128))
  _exact_int(s,"s",1 << 128, -(1 << 128))
  _exact_int(n,"n",1 << 128, -(1 << 128))
  _exact_tables()
  m=self.m;m.regs=[generic.POISON]*16;m.xmm=[generic.POISON|generic.POISON<<64]*16;m.cf=m.zf=m.sf=m.of=m.pf=False
  m.regs[generic.RAX]=s&generic.MASK[8];m.regs[generic.RDX]=n&0xffffffff;m.regs[generic.RSP]=generic.STACK_TOP-0x100;m.regs[generic.RBX]=0x12340000
  start,stop=(0x51c9b26,0x51c9b75) if lane==0 else (0x51c9b9b,0x51c9c06)
  pc=start;seen=set()
  for _ in range(64):
   if pc==stop:
    first=m.xmm[0]&generic.MASK[8]
    return (str(first) if lane==0 else f'{first}\t{m.memory.read(generic.STACK_TOP-0x100+0x48,8)}'),seen
   if not start<=pc<stop:raise ValueError('escaped pair window')
   row=m.cache.get(pc)
   if row is None:row=generic.decode(m.read_code,pc);m.cache[pc]=row
   if row.op in ('call','calli','ret'):raise ValueError('helper calls forbidden')
   seen.add(pc);pc=m.step(row)
  raise ValueError('step bound')
def model(lane,s,n):
 _exact_int(lane,"lane",1 << 128, -(1 << 128))
 _exact_int(s,"s",1 << 128, -(1 << 128))
 _exact_int(n,"n",1 << 128, -(1 << 128))
 _exact_tables()
 corrected_s,corrected_n=native.corrected_pair(s,n)
 v=max(0.0,float(corrected_s)+float(corrected_n)/1e9)
 return str(generic.to_bits(v)) if lane==0 else f'{generic.to_bits(min(60.0,v))}\t{generic.to_bits(v)}'

import capstone

def oracle(binary=native.TARGET):
 _exact_path_or_text(binary,"binary")
 _exact_tables()
 blob=Path(binary).read_bytes()
 if len(blob)!=105896032 or hashlib.sha256(blob).hexdigest()!=native.SHA:raise ValueError('pinned node115 identity mismatch')
 record=native.analyze(blob);assert record==json.loads((native.PACKET/'records.json').read_text());image=generic.Image(blob);engine=Engine(image)
 swords=[-(1<<63),-(1<<63)+1,-(1<<53)-1,-121,-61,-60,-2,-1,0,1,2,59,60,61,119,120,(1<<53)-1,1<<53,(1<<53)+1,(1<<63)-2,(1<<63)-1]
 nwords=[-(1<<31),-1000000001,-1000000000,-1,0,1,999999999,1000000000,1000000001,(1<<31)-1]
 pairs={(s,n) for s in swords for n in nwords};state=0x1151a7
 for _ in range(1024):
  state=(state*6364136223846793005+1442695040888963407)&generic.MASK[8];s=state-(1<<64) if state>>63 else state
  state=(state*6364136223846793005+1442695040888963407)&generic.MASK[8];n=state&0xffffffff;n=n-(1<<32) if n>>31 else n;pairs.add((s,n))
 inputs=[];expected=[];seen=set()
 for lane in [0,1]:
  for s,n in sorted(pairs):
   answer,trace=engine.run(lane,s,n);assert answer==model(lane,s,n),(lane,s,n,answer,model(lane,s,n))
   inputs.append(f'{lane}\t{s}\t{n}\n');expected.append(answer+'\n');seen.update(trace)
 cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True;selected=[];conversions=[]
 for va in sorted(seen):
  row=generic.decode(engine.m.read_code,va);raw=bytes(engine.m.read_code(va,row.size));other=list(cs.disasm(raw,va));assert len(other)==1 and other[0].size==row.size
  selected.append({'va':hex(va),'raw_hex':raw.hex(),'size':row.size})
  if row.op=='cvtsi2sd':conversions.append({'va':hex(va),'raw_hex':raw.hex(),'source_bytes':other[0].operands[1].size})
 assert sorted(c['source_bytes'] for c in conversions)==[4,4,8,8]
 controls=[]
 for name,va,newraw,args in [('divisor',0x458d50,struct.pack('<d',1e6),(0,1,500000000)),('cap',0x459718,struct.pack('<d',120.0),(1,120,0)),('correction-sign',0x51c9b2a,b'\x99',(0,-1,1000000001))]:
  changed=bytearray(blob);off=image.offset(va);old=bytes(changed[off:off+len(newraw)]);changed[off:off+len(newraw)]=newraw
  private=Engine(generic.Image(bytes(changed)));before,_=engine.run(*args);after,_=private.run(*args);assert before!=after,(name,before,after)
  try:native.analyze(changed)
  except ValueError as error:rejected=str(error)
  else:raise ValueError('static binding accepted mutation')
  controls.append({'name':name,'va':hex(va),'old_hex':old.hex(),'new_hex':newraw.hex(),'inputs':args,'before':before,'after':after,'binding_rejected':rejected})
 return {'inputs':''.join(inputs).encode(),'expected':''.join(expected).encode(),'record':record,'controls':controls,'selected_instructions':selected,'conversions':conversions,'rows':len(inputs)}

PACKET=ROOT/'research/work-items/RE-014-node115-latency-pair-rust'
COMPONENT=ROOT/'src/node115-latency-pair'
def need(ok,message):
 _exact_condition(ok,message)
 _exact_tables()
 if not ok:raise ValueError(message)
def sha(raw):
 _exact_image_data(raw,"raw")
 _exact_tables()
 return hashlib.sha256(raw).hexdigest()
def build(binary,rustc,output):
 _exact_path_or_text(binary,"binary")
 _exact_path_or_text(rustc,"rustc")
 _exact_path_or_text(output,"output")
 _exact_tables()
 import subprocess
 output=Path(output);need(not output.exists(),'output must be new')
 result=oracle(binary);freeze=json.loads((PACKET/'FREEZE.json').read_text())
 need(sha(result['inputs'])==freeze['input_sha256'] and sha(result['expected'])==freeze['expected_sha256'],'frozen expectations differ before compiler')
 need(result['record']==json.loads((PACKET/'native-records.json').read_text()),'owner record differs')
 need(json.loads(json.dumps(result['controls']))==json.loads((PACKET/'native-controls.json').read_text()),'native controls differ')
 need(result['selected_instructions']==json.loads((PACKET/'selected-instructions.json').read_text()),'selected instruction rows differ')
 need(result['conversions']==json.loads((PACKET/'conversion-bindings.json').read_text()),'conversion widths differ')
 need((COMPONENT/'target-smoke.tsv').read_bytes()==(PACKET/'target-smoke.tsv').read_bytes(),'smoke fixture differs')
 version=subprocess.check_output([str(rustc),'-Vv'],text=True);need(version.startswith('rustc 1.94.1 ('),'pinned Rust1.94.1 required')
 output.mkdir(parents=True);(output/'inputs.tsv').write_bytes(result['inputs']);(output/'expected.tsv').write_bytes(result['expected']);commands=[]
 def run(args,**kw):
  args=list(map(str,args));commands.append(args);return subprocess.run(args,capture_output=True,text=True,**kw)
 def library(source,folder,opt):
  folder.mkdir();lib=folder/'libnode115_latency_pair.rlib'
  p=run([rustc,'--edition=2021','--crate-name','node115_latency_pair','--crate-type','rlib','-C',f'opt-level={opt}','-C','overflow-checks=on','-C','codegen-units=1','-C','metadata=node115_latency_pair','-D','warnings',source,'-o',lib]);need(p.returncode==0,p.stderr)
  exe=folder/'driver';p=run([rustc,'--edition=2021','-C',f'opt-level={opt}',COMPONENT/'input_only_driver.rs','--extern',f'node115_latency_pair={lib}','-D','warnings','-o',exe]);need(p.returncode==0,p.stderr);return lib,exe
 def smoke(source,folder):
  exe=folder/'smoke-test';p=run([rustc,'--edition=2021','--test',source,'-D','warnings','-o',exe]);need(p.returncode==0,p.stderr);return run([exe])
 profiles={}
 for opt in (0,3):
  _,exe=library(COMPONENT/'lib.rs',output/f'o{opt}',opt);p=run([exe],input=result['inputs'].decode());need(p.returncode==0 and p.stdout.encode()==result['expected'],'compiled Rust differs')
  (output/f'output-o{opt}.tsv').write_text(p.stdout);profiles[str(opt)]={'rows':result['rows'],'match':True,'stdout_sha256':sha(p.stdout.encode())}
 p=smoke(COMPONENT/'lib.rs',output);need(p.returncode==0,p.stdout+p.stderr);(output/'smoke-output.txt').write_text(p.stdout)
 source=(COMPONENT/'lib.rs').read_text();mutants=[]
 for name,old,new in [('divisor','1_000_000_000.0','1_000_000.0'),('cap','value.min(60.0)','value.min(120.0)'),('correction','wide < 0','wide < -1'),('saved-value','saved_value: value,','saved_value: value.min(60.0),')]:
  need(source.count(old)==1,'mutation binding changed');folder=output/('mutant-'+name);folder.mkdir();changed=folder/'lib.rs';changed.write_text(source.replace(old,new));(folder/'target-smoke.tsv').write_bytes((COMPONENT/'target-smoke.tsv').read_bytes())
  _,exe=library(changed,folder/'build',3);p=run([exe],input=result['inputs'].decode());need(p.returncode==0,'mutant must emit rows')
  actual=p.stdout.splitlines();expected=result['expected'].decode().splitlines();mismatch=sum(a!=b for a,b in zip(actual,expected));need(len(actual)==len(expected) and mismatch>0,'mutant escaped')
  p=smoke(changed,folder);need(p.returncode!=0,'mutant passed target-smoke');mutants.append({'name':name,'mismatches':mismatch,'rows':len(actual),'compiled_smoke_exit':p.returncode})
 repeat,_=library(COMPONENT/'lib.rs',output/'o3-repeat',3);raw=(output/'o3/libnode115_latency_pair.rlib').read_bytes();need(raw==repeat.read_bytes(),'raw own archive differs')
 report={'rows':result['rows'],'profiles':profiles,'compiled_mutants':mutants,'raw_own_rlib_equal':True,'rlib_sha256':sha(raw),'source_sha256':sha(source.encode()),'compiler':version,'commands':commands,'captured_process_executed':False,'offline_python_instruction_evaluation_authorized':True}
 (output/'build-result.json').write_text(json.dumps(report,indent=2)+'\n');return report
if __name__=='__main__':
 import argparse
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--binary',type=Path,default=native.TARGET);p.add_argument('--rustc',type=Path,required=True);p.add_argument('--output',type=Path,required=True);args=p.parse_args();r=build(args.binary,args.rustc,args.output);print(json.dumps({k:r[k] for k in ('rows','compiled_mutants','raw_own_rlib_equal')}))
