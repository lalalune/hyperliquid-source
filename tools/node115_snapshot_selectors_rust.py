"""Compare node115 selected worker/wrapper/mode/exit routes with real Rust."""
import argparse
import hashlib
import json
import struct
from pathlib import Path
import subprocess
import decimal_scaled_u64 as cpu
import snapshot_selection_static as native
from elf_index import sections

ROOT=Path(__file__).resolve().parents[1]
TARGET=ROOT/'artifacts/node/115/hl-node'
COMPONENT=ROOT/'src/node115-snapshot-selectors'
PACKET=ROOT/'research/work-items/RE-014-node115-snapshot-selectors-rust'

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
    _exact_int(CTX, "ctx", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_path(TARGET, "target")

def need(ok,message):
 if type(ok) not in (bool, int):
     raise ValueError("condition must be an exact bool or int")
 _exact_str(message, "message")
 if not ok:raise ValueError(message)

def sha(raw):
 _exact_bytes(raw, "raw")
 _exact_tables()
 return hashlib.sha256(raw).hexdigest()

class Image:
 file_offset=cpu.Image.file_offset
 _fdes=cpu.Image._fdes
 _slots=cpu.Image._slots
 fde_of=cpu.Image.fde_of
 fetch=cpu.Image.fetch
 read_only=cpu.Image.read_only
 def __init__(self,data):
  self.data=data
  self.sections={s['name']:(s['address'],s['offset'],s['size']) for s in sections(data) if s['type']!=8}
  self.text_va,self.text_off,self.text_size=self.sections['.text']
  self.rodata=self.sections['.rodata']
  self.fdes=self._fdes();self.starts=[r[0] for r in self.fdes]
  self.slots=self._slots();self.cache={}

CTX=cpu.INPUT+0x1000
class Machine(cpu.Machine):
 def bounds(self,at,size,write=False):
  roles=[(cpu.STACK,0x100)]
  if not write:roles.extend([(cpu.INPUT,64),(CTX,64)])
  if not any(lo<=at and at+size<=lo+n for lo,n in roles):raise ValueError('memory outside qualified roles')
 def load(self,at,size):
  self.bounds(at,size);return super().load(at,size)
 def store(self,at,size,value):
  self.bounds(at,size,True);return super().store(at,size,value)
 def spill(self,at,reg,size):
  self.bounds(at,size,True);return super().spill(at,reg,size)
 def reload(self,reg,at,size):
  self.bounds(at,size);return super().reload(reg,at,size)
 def call(self,target,where):
  raise ValueError('call outside selected projection')

def put(m,at,size,value):
 _exact_image(m)
 _exact_int(at, "at", 1 << 128, -(1 << 128))
 _exact_int(size, "size", 1 << 128, -(1 << 128))
 _exact_int(value, "value", 1 << 128, -(1 << 128))
 _exact_tables()
 for i,b in enumerate(value.to_bytes(size,'little')):m.mem[at+i]=b

def drive(m,stops,allowed):
 _exact_image(m)
 _exact_dict(stops, "stops")
 _exact_value(stops, "stops")
 _exact_list(allowed, "allowed")
 for _span in allowed:
     _exact_tuple(_span, "allowed span", 2)
     _exact_int(_span[0], "allowed start")
     _exact_int(_span[1], "allowed end")
 _exact_tables()
 for _ in range(64):
  if m.pc in stops:return stops[m.pc],m.seen
  if not any(lo<=m.pc<hi for lo,hi in allowed):raise ValueError('control escaped selected regions')
  m.step()
 raise ValueError('selected instruction bound')

def worker(image,which,word,count):
 _exact_int(which, "which", 1 << 128, -(1 << 128))
 _exact_int(word, "word", 1 << 128, -(1 << 128))
 _exact_int(count, "count", 1 << 128, -(1 << 128))
 _exact_tables()
 a=native.MAINS[which];m=Machine(image);m.set_reg(cpu.RSI,cpu.INPUT)
 put(m,cpu.INPUT,8,word);put(m,cpu.INPUT+16,8,count)
 m.pc=a+0x19
 return drive(m,{a+0x28:'A',a+0x5da:'L',a+0x482:'E'},
              [(a+0x19,a+0x28),(a+0x474,a+0x482)])

def wrapper(image,which,word,byte,mode):
 _exact_int(which, "which", 1 << 128, -(1 << 128))
 _exact_int(word, "word", 1 << 128, -(1 << 128))
 _exact_int(byte, "byte", 1 << 128, -(1 << 128))
 _exact_int(mode, "mode", 1 << 128, -(1 << 128))
 _exact_tables()
 a=native.WRAPPERS[which];m=Machine(image)
 m.set_reg(cpu.RDI,cpu.INPUT);m.set_reg(cpu.RSI,CTX);m.set_reg(cpu.RSP,cpu.STACK);m.set_reg(cpu.R8,mode)
 for i in range(32):m.mem[cpu.INPUT+i]=0
 put(m,cpu.INPUT,8,word);put(m,cpu.INPUT+0x1a,1,byte);put(m,CTX+0x28,8,0x55)
 m.pc=a+0x14
 path,seen=drive(m,{a+0xa2:4,a+0x58:(0 if which==0 else 3),a+0x119:(2 if which==0 else 1)},
                 [(a+0x14,a+0x58),(a+0x8d,a+0xa2)])
 normalized=m.get(cpu.R12,64)
 if normalized not in (0,1):raise ValueError('undefined normalized mode')
 return f'{path}\t{normalized}',seen

def mode_gate(image,which,mode):
 _exact_int(which, "which", 1 << 128, -(1 << 128))
 _exact_int(mode, "mode", 1 << 128, -(1 << 128))
 _exact_tables()
 a=native.MAINS[which];m=Machine(image);m.set_reg(cpu.RSP,cpu.STACK)
 put(m,cpu.STACK+0x38,8,0x115);put(m,cpu.STACK+0x40,8,mode)
 m.pc=a+0x43b
 return drive(m,{a+0x44c:'1',a+0x530:'0'},[(a+0x43b,a+0x44c)])

def exit_gate(image,tag):
 _exact_int(tag, "tag", 1 << 128, -(1 << 128))
 _exact_tables()
 m=Machine(image);m.set_reg(cpu.RDI,cpu.INPUT);put(m,cpu.INPUT,2,tag)
 m.pc=0x2308124
 return drive(m,{0x230812e:'U',0x23081b6:'U',0x2308171:'U',0x2308274:'K'},
              [(0x2308124,0x230812e),(0x230815c,0x2308171)])

def inspect(binary):
 _exact_path_or_text(binary, "binary")
 _exact_tables()
 data=Path(binary).read_bytes()
 if len(data)!=105896032 or sha(data)!=native.SHA:raise ValueError('pinned node115 identity mismatch')
 record=native.analyze(data)
 if record!=json.loads((native.PACKET/'records.json').read_text()):raise ValueError('accepted static records changed')
 shared=cpu.Image(data)
 blocker={'shared_image':'target-independent sections and FDEs','file_backed_sections':len(shared.sections)}
 image=Image(data)
 for owner in record['owners']:
  if image.fde_of(int(owner['start'],16))!=(int(owner['start'],16),int(owner['end'],16)):
   raise ValueError('independent FDE mapping differs')
 return data,image,record,blocker


def oracle(binary=TARGET):
 data,image,record,blocker=inspect(binary)

 words=sorted(set(range(64))|{(1<<63)+i for i in range(-64,65)}|{((1<<64)-1)-i for i in range(64)})
 counts=list(range(103))+[(1<<63)-1,1<<63,(1<<64)-1]
 flags=(0,1,0xffffffff,1<<32,1<<63,(1<<64)-1)
 bytes_=(0,1,2,128,255)
 inputs=[];expected=[];seen=set();parts={}
 for which in range(4):
  for word in words:
   for count in counts:
    result,trace=worker(image,which,word,count)
    model='A' if word==1<<63 else 'L' if count>=101 else 'E'
    if result!=model:raise ValueError('worker model differs')
    inputs.append(f'W\t{which}\t{word}\t{count}\n');expected.append(result+'\n');seen.update(trace)
 parts['worker']=len(inputs)
 for which in range(2):
  for word in words:
   for byte in bytes_:
    for flag in flags:
     result,trace=wrapper(image,which,word,byte,flag)
     path=4 if word==(1<<63)+1 else ((0 if byte else 2) if which==0 else (3 if byte else 1))
     model=f'{path}\t{int(bool(flag&0xffffffff))}'
     if result!=model:raise ValueError('wrapper model differs')
     inputs.append(f'O\t{which}\t{word}\t{byte}\t{flag}\n');expected.append(result+'\n');seen.update(trace)
 parts['wrapper']=len(inputs)-parts['worker']
 modes=(0,1,2,255,1<<32,1<<63,(1<<64)-1)
 for which in range(4):
  for mode in modes:
   result,trace=mode_gate(image,which,mode)
   if result!=str(int(mode==1)):raise ValueError('mode model differs')
   inputs.append(f'M\t{which}\t{mode}\n');expected.append(result+'\n');seen.update(trace)
 parts['mode']=len(inputs)-sum(parts.values())
 for tag in range(65536):
  result,trace=exit_gate(image,tag)
  if result!=('K' if 266<=tag<=351 else 'U'):raise ValueError('exit prefix differs')
  inputs.append(f'X\t{tag}\n');expected.append(result+'\n');seen.update(trace)
 parts['exit']=len(inputs)-sum(parts.values())
 controls=[]
 cases=[
 ('worker-overflow-condition',native.MAINS[0]+0x23,0x80,'worker',(0,1<<63,101)),
 ('count-threshold',native.MAINS[0]+0x47b,102,'worker',(0,0,101)),
 ('wrapper-input-width',native.WRAPPERS[0]+0x14,0x4d,'wrapper',(0,1<<63,128,1<<32)),
 ('wrapper-byte-equality',native.WRAPPERS[0]+0x51,1,'wrapper',(0,0,1,0)),
 ('exact-mode',native.MAINS[0]+0x440,2,'mode',(0,1)),
 ('exit-range',0x230816a,26,'exit',(266,))]
 functions={'worker':worker,'wrapper':wrapper,'mode':mode_gate,'exit':exit_gate}
 for name,va,byte,kind,args in cases:
  original=image.data[image.file_offset(va)]
  changed=bytearray(data);changed[image.file_offset(va)]=byte
  private=Image(bytes(changed))
  before=functions[kind](image,*args)[0];after=functions[kind](private,*args)[0]
  if before==after:raise ValueError('actual byte control escaped: '+name)
  try:native.analyze(changed)
  except ValueError as error:rejected=str(error)
  else:raise ValueError('static binding accepted private mutation')
  controls.append({'name':name,'va':hex(va),'old':original,'new':byte,'kind':kind,
                   'inputs':args,'before':before,'after':after,'binding_rejected':rejected})
 import capstone
 decoder=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);instruction_rows=[]
 for va in sorted(seen):
  ins=image.fetch(va);raw=data[ins.off:ins.off+ins.size];other=list(decoder.disasm(raw,va))
  if len(other)!=1 or other[0].size!=ins.size:raise ValueError('independent raw decode differs')
  instruction_rows.append({'va':hex(va),'size':ins.size,'raw_hex':raw.hex()})

 rawin=''.join(inputs).encode();rawout=''.join(expected).encode()
 return {'inputs':rawin,'expected':rawout,'count':len(inputs),'distinct_inputs':len(set(inputs)),
         'record':record,'controls':controls,'parts':parts,'selected_instructions':instruction_rows,'blocker':blocker}


def build(binary,rustc,output):
    output=Path(output)
    need(not output.exists(),'output must be new')
    result=oracle(binary)
    freeze=json.loads((PACKET/'FREEZE.json').read_text())
    need(sha(result['inputs'])==freeze['input_sha256'] and sha(result['expected'])==freeze['expected_sha256'],
         'frozen expectations differ before compiler')
    version=subprocess.check_output([str(rustc),'-Vv'],text=True)
    need(version.startswith('rustc 1.94.1 ('),'pinned rustc1.94.1 required')
    output.mkdir(parents=True)
    (output/'inputs.tsv').write_bytes(result['inputs']);(output/'expected.tsv').write_bytes(result['expected'])
    commands=[]
    def run(argv,**kwargs):
        argv=list(map(str,argv));commands.append(argv)
        return subprocess.run(argv,text=True,capture_output=True,**kwargs)
    def library(source,folder,opt):
        folder.mkdir()
        lib=folder/'libnode115_snapshot_selectors.rlib'
        args=[rustc,'--edition=2021','--crate-name','node115_snapshot_selectors','--crate-type','rlib',
              '-C',f'opt-level={opt}','-C','codegen-units=1','-C','overflow-checks=on',
              '-C','metadata=node115_snapshot_selectors','-D','warnings',source,'-o',lib]
        p=run(args);need(p.returncode==0,p.stderr)
        exe=folder/'driver'
        p=run([rustc,'--edition=2021','-C',f'opt-level={opt}','-D','warnings',
               COMPONENT/'input_only_driver.rs','--extern',f'node115_snapshot_selectors={lib}','-o',exe])
        need(p.returncode==0,p.stderr)
        return lib,exe
    profiles={}
    for opt in (0,3):
        _,exe=library(COMPONENT/'lib.rs',output/f'o{opt}',opt)
        p=run([exe],input=result['inputs'].decode())
        need(p.returncode==0 and p.stdout.encode()==result['expected'],'compiled Rust differs')
        (output/f'output-o{opt}.tsv').write_text(p.stdout)
        profiles[str(opt)]={'rows':result['count'],'match':True,'stdout_sha256':sha(p.stdout.encode())}
    def test(source,folder):
        exe=folder/'smoke-test'
        p=run([rustc,'--edition=2021','--test',source,'-o',exe]);need(p.returncode==0,p.stderr)
        return run([exe])
    p=test(COMPONENT/'lib.rs',output);need(p.returncode==0,p.stdout+p.stderr)
    (output/'unit-test-output.txt').write_text(p.stdout)
    source=(COMPONENT/'lib.rs').read_text();mutants=[]
    for name,old,new in [('worker-sentinel','selector == ALL','selector == SPECIAL'),
                         ('count','count >= 101','count > 101'),
                         ('normalization-width','raw_mode as u32','raw_mode'),
                         ('selector-byte','selector_byte != 0','selector_byte & 1 != 0'),
                         ('mode','mode == 1','mode != 0'),
                         ('exit','266..=351','267..=351')]:
        need(source.count(old)==1,'compiled mutation binding changed')
        folder=output/('mutant-'+name);folder.mkdir()
        changed=folder/'lib.rs';changed.write_text(source.replace(old,new))
        (folder/'target-smoke.tsv').write_bytes((COMPONENT/'target-smoke.tsv').read_bytes())
        _,exe=library(changed,folder/'build',3)
        p=run([exe],input=result['inputs'].decode())
        need(p.returncode==0,'mutant must emit comparison rows')
        actual=p.stdout.splitlines();expected=result['expected'].decode().splitlines()
        mismatch=sum(a!=b for a,b in zip(actual,expected))
        need(len(actual)==len(expected) and mismatch>0,'compiled mutation escaped')
        smoke=test(changed,folder)
        need(smoke.returncode!=0,'mutant passed compiled target-smoke assertions')
        mutants.append({'name':name,'rows':len(actual),'mismatches':mismatch,'compiled_smoke_exit':smoke.returncode})
    repeat,_=library(COMPONENT/'lib.rs',output/'o3-repeat',3)
    original=(output/'o3/libnode115_snapshot_selectors.rlib').read_bytes()
    need(original==repeat.read_bytes(),'raw own-rust archive not reproducible')
    report={'rows':result['count'],'distinct_inputs':result['distinct_inputs'],'profiles':profiles,
            'compiled_mutants':mutants,'raw_own_rlib_equal':True,'rlib_sha256':sha(original),
            'source_sha256':sha(source.encode()),'rustc':version,'commands':commands,
            'authorized_offline_python_instruction_evaluation':True,'native_capture_executed':False}
    (output/'build-result.json').write_text(json.dumps(report,indent=2)+'\n')
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary',type=Path,default=TARGET)
    parser.add_argument('--rustc',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    report=build(args.binary,args.rustc,args.output)
    print(json.dumps({k:report[k] for k in ('rows','distinct_inputs','profiles','compiled_mutants','raw_own_rlib_equal')}))
