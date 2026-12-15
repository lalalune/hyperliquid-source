"""Node115 qualified ready-vector identity relation; captured artifacts stay inert."""
from pathlib import Path
import hashlib,json,random,struct,subprocess
import evm_amount_scale as engine
import tls_lock_id_static as native
from fde_extents import eh_frame_records
ROOT=Path(__file__).resolve().parents[1]
BINARY='artifacts/node/115/hl-node'
SHA256='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CRATE=ROOT/'src/node115-ready-identity'
PACKET=ROOT/'research/work-items/RE-001-ready-identity-rust-115'
def require(ok,message):
 _exact_bool(ok, "ok")
 _exact_str(message, "message")
 if not ok:raise ValueError(message)
class NoExternalMemory:
 def in_rodata(self,*args):return False
 def read(self,*args):raise engine.Unmodelled('Only initialized synthetic own-code RAM')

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
        if not -(1 << 512) <= value <= (1 << 512):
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


def _exact_secs_any(secs, label="sections"):
    if type(secs) is dict:
        rows = list(secs.values())
        for key in secs:
            _exact_str(key, label + " key")
    elif type(secs) is list:
        rows = secs
    else:
        raise ValueError("%s must be an exact list or dict" % label)
    if not rows:
        raise ValueError("%s must be nonempty" % label)
    for sec in rows:
        _exact_dict(sec, label + " entry")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec.get(field), label + " " + field)
        _exact_str(sec.get("name"), label + " name")
    return secs


def _exact_segs(segs):
    _exact_list(segs, "segments")
    if not segs:
        raise ValueError("segments must be nonempty")
    for seg in segs:
        _exact_tuple(seg, "segment", 3)
        for value in seg:
            _exact_int(value, "segment field")
    return segs


def _exact_obj(value, label):
    if type(value) in (str, bytes, bytearray, int, float, bool, list,
                       tuple, dict, set, frozenset, type(None)):
        raise ValueError("%s must be an exact object" % label)
    return value


def _exact_schedule(schedule):
    if schedule is None:
        return schedule
    if type(schedule) not in (list, tuple):
        raise ValueError("schedule must be an exact list or tuple")
    for entry in schedule:
        if entry is not None:
            _exact_int(entry, "schedule entry")
    return schedule


def _exact_feat(feat):
    _exact_dict(feat, "features")
    for key, value in feat.items():
        _exact_str(key, "feature name")
        _exact_bool(value, "feature " + key)
    return feat


def _exact_params(parameters):
    _exact_dict(parameters, "parameters")
    if not parameters:
        raise ValueError("parameters must be nonempty")
    for key, value in parameters.items():
        _exact_str(key, "parameter name")
        _exact_int(value, "parameter " + key, 1 << 128, -(1 << 128))
    return parameters


def _exact_int_dict(value, label):
    _exact_dict(value, label)
    for key, item in value.items():
        _exact_int(key, label + " key", 1 << 128, -(1 << 128))
        _exact_int(item, label + " value", 1 << 128, -(1 << 128))
    return value



def _exact_tables():
    _exact_str(BINARY, "binary")
    _exact_path(CRATE, "crate")
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")

def own_machine(path):
    _exact_path_or_text(path, "path")
    data = Path(path).read_bytes()
    if len(data) < 64:
        raise ValueError('Truncated own Rust object')
    if data[:6] != b'\x7fELF\x02\x01' or int.from_bytes(data[16:18], 'little') != 1 or int.from_bytes(data[18:20], 'little') != 62:
        raise ValueError('Expected our Linux x86-64 relocatable Rust object')
    image = engine.Image(data)
    if any((name.startswith(('.rela.text', '.rel.text')) for name in image.sec)):
        raise ValueError('External code relocations are not supported')
    text = [(name, section) for name, section in image.sec.items() if name == '.text.node115_identity_probe' and section[2]]
    if len(text) != 1 or text[0][0] != '.text.node115_identity_probe':
        raise ValueError('Exactly one known Rust scalar section required')
    _, (_, offset, size) = text[0]
    body = data[offset:offset + size]
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_REG, CS_OP_IMM, CS_OP_MEM
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    instructions = list(cs.disasm(body, 1048576))
    rows = []
    if sum((i.size for i in instructions)) != len(body):
        raise ValueError('Incomplete own-object decoding')
    for ins in instructions:
        operands = []
        for op in ins.operands:
            if op.type == CS_OP_REG:
                register, width = engine.REGS[ins.reg_name(op.reg)]
                operands.append(('r', register, width))
            elif op.type == CS_OP_IMM:
                operands.append(('i', op.imm))
            elif op.type == CS_OP_MEM:
                if ins.reg_name(op.mem.base) == 'rip':
                    raise ValueError('External data reference')
                base = engine.REGS[ins.reg_name(op.mem.base)][0] if op.mem.base else None
                index = engine.REGS[ins.reg_name(op.mem.index)][0] if op.mem.index else None
                operands.append(('m', op.size, base, index, op.mem.scale, op.mem.disp))
            else:
                raise ValueError('Unsupported operand')
        if ins.mnemonic == 'call':
            raise ValueError('Opaque compiled helper call')
        rows.append((ins.address, ins.mnemonic, tuple(operands), ins.address + ins.size))
    return (engine.Machine(rows, NoExternalMemory(), {}), body, instructions)


def evaluate(m,rows,key,counter,enabled,offset=0):
 _exact_obj(m, "m")
 if type(rows) not in (list, tuple):
     raise ValueError("rows must be an exact list or tuple")
 if type(key) not in (list, tuple):
     raise ValueError("key must be an exact list or tuple")
 _exact_int(counter, "counter", 1 << 512, -(1 << 512))
 _exact_int(enabled, "enabled", 1 << 512, -(1 << 512))
 _exact_int(offset, "offset", 1 << 512, -(1 << 512))
 m.reset();m.setreg(engine.RSP,engine.STACK_TOP);m.store(engine.STACK_TOP,8,engine.RET_MAGIC)
 saved={r:0x1122334400000000+r for r in (engine.RBX,engine.RBP,engine.R12,engine.R13,engine.R14,engine.R15)}
 for r,v in saved.items():m.setreg(r,v)
 rp=engine.BUFFER+4096+offset;kp=engine.BUFFER+8192+offset;bp=engine.BUFFER+12288+offset
 def raw(address,blob):
  for i,b in enumerate(blob):m.store(address+i,1,b)
 raw(kp,bytes([0xa5])*40);m.store(kp,8,bp);m.store(kp+8,8,len(key[0]));m.store(kp+16,4,key[1]);m.store(kp+24,8,key[2]);raw(bp,key[0])
 for i,row in enumerate(rows):
  at=rp+56*i;data=bp+256*(i+1);raw(at,bytes([0x5a+i])*56);m.store(at,8,data);m.store(at+8,8,len(row[0]));m.store(at+16,4,row[1]);m.store(at+24,8,row[2]);raw(data,row[0])
 for r,v in zip((engine.RDI,engine.RSI,engine.RDX,engine.RCX,engine.R8,engine.R9),(engine.BUFFER,rp,len(rows),kp,counter,enabled)):m.setreg(r,v)
 require(m.run(0x100000,limit=20000)==engine.RET_MAGIC,'Own return failed')
 for r,v in saved.items():require(m.known[r]==engine.MASK and m.regs[r]==v,'Saved register changed')
 flag=m.load(engine.BUFFER,8);return [m.load(engine.BUFFER+8*i,8) for i in range(3)] if flag else [0]

def raw_record(blob,word,token,fill):
 _exact_image_data(blob, "blob")
 _exact_int(word, "word", 1 << 512, -(1 << 512))
 _exact_int(token, "token", 1 << 512, -(1 << 512))
 _exact_int(fill, "fill", 1 << 512, -(1 << 512))
 r=bytearray([fill]*56);struct.pack_into('<QQI',r,0,0x100000+fill*256,len(blob),word);struct.pack_into('<Q',r,24,token);return bytes(r)
def project(code,rows,key,counter,enabled):
 _exact_image_data(code, "code")
 if type(rows) not in (list, tuple):
     raise ValueError("rows must be an exact list or tuple")
 if type(key) not in (list, tuple):
     raise ValueError("key must be an exact list or tuple")
 _exact_int(counter, "counter", 1 << 512, -(1 << 512))
 _exact_int(enabled, "enabled", 1 << 512, -(1 << 512))
 p=native.probe_layout(code)
 if enabled!=p['enabled_value']:return dict(selected_path=True,value=False,counter=counter)
 if counter>=p['borrow_limit']:return dict(selected_path=False,reason='borrow-failure route unqualified')
 assert p['stride_multiply']==p['stride_increment']==56
 input_offsets=[code[0xa1],code[0xa5],code[0xb1]]
 kp=raw_record(*key,0xa5)
 for row in rows:
  rp=raw_record(*row,0x5a)
  if all(rp[f['record_offset']:f['record_offset']+f['width']]==kp[i:i+f['width']] for f,i in zip(p['fields'],input_offsets)) and row[0]==key[0]:return dict(selected_path=True,value=True,counter=counter)
 return dict(selected_path=True,value=False,counter=counter)

def native_record(data):
 _exact_image_data(data, "data")
 require(len(data)==105896032 and hashlib.sha256(data).hexdigest()==SHA256,'Wrong node115 target')
 report=native.analyze(data);require(report==json.loads((native.PACKET/'records.json').read_bytes()),'Retained native certificate changed')
 image=engine.Image(data);_,frames=eh_frame_records(data)
 _,off,size=image.section('.rela.dyn');require(off+size<=len(data) and size%24==0,'Truncated relocation table');relocs=list(struct.iter_unpack('<QQq',data[off:off+size]))
 slots=set(native.BINDINGS)|set(native.LOCATIONS)|{0x64df9f8}
 for slot in slots:require(len([r for r in relocs if r[0]==slot])==1,'Duplicate/missing selected relocation writer')
 from capstone import Cs,CS_ARCH_X86,CS_MODE_64
 cs=Cs(CS_ARCH_X86,CS_MODE_64);owners=[]
 for name,(start,end,sha) in native.OWNERS.items():
  fs=[f for f in frames if f['start']==start];require(len(fs)==1 and fs[0]['end']==end,'Unique full owner FDE required')
  require(not any(f['start']<end and f['end']>start and f!=fs[0] for f in frames),'Overlapping native FDE')
  body=image.read(start,end-start);ins=list(cs.disasm(body,start));require(sum(i.size for i in ins)==len(body),'Incomplete native export')
  owners.append(dict(role=name,start=hex(start),end=hex(end),bytes=len(body),instructions=len(ins),sha256=hashlib.sha256(body).hexdigest(),export=[f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins]))
 code=image.read(0x154cd10,299)
 for at,h in [(0xe,'807f2001'),(0x21,'83f801'),(0x67,'64498b0e'),(0x75,'4839c1'),(0x7e,'488d4101'),(0x82,'64498906'),(0x9e,'4c8b7f18'),(0xa2,'448b6710'),(0xae,'4c8b7708'),(0xe8,'4c89f2'),(0xf1,'85c0'),(0x10b,'6449890e')]:
  require(code[at:at+len(bytes.fromhex(h))]==bytes.fromhex(h),'Ready scan/state opcode changed')
 return dict(target_sha256=SHA256,existing_certificate=report,owners=owners,normal_helper='GLOB_DAT symbol11 bcmp via0x64df9f8; ordinary ABI-preserving return/equality contract is a premise, runtime implementation/interposition excluded',projection='Enabled input!=1 returns false; ready TLS counter<2^63-1 admits finite56B vector scan, three scalar equalities then bytes equal; both local returning outcomes restore original counter',limits='New logical API/adapter, no original Rust type/ABI/TLS lifecycle/panic/unwind/actual counter mutation/ordering/caller effects or byte identity. All encoded slices valid<=isizeMAX, stricter than native deferred bcmp reads.')

def corpus():
 rows=[];seen=set()
 def add(records,key):
  signature=(tuple(records),key)
  if signature not in seen:seen.add(signature);rows.append((records,key))
 for length in (0,1,7,8,15,16,31,32,63,64,65,127,128):
  payload=bytes((i*37+length)&255 for i in range(length));key=(payload,0x89abcdef,0xfedcba9876543210)
  other=payload[:-1]+bytes([payload[-1]^1]) if payload else b'x'
  mismatch=(other,key[1],key[2]);word=(payload,key[1]^1,key[2]);token=(payload,key[1],key[2]^1)
  for r in ([],[key],[mismatch],[word],[token],[mismatch,key],[word,token,key],[key,key],[key,mismatch],[key,word,key]):add(r,key)
  add([(payload+b'x',key[1],key[2])],key)
  if payload:add([(payload[:-1],key[1],key[2])],key)
  for position in sorted({0,length//2,length-1}) if length else []:
   changed=bytearray(payload);changed[position]^=1;add([(bytes(changed),key[1],key[2])],key)
 for word in (0,1,0x7fffffff,0x80000000,0xffffffff):
  for token in (0,1,0x7fffffffffffffff,0x8000000000000000,0xffffffffffffffff):
   key=(b'\x00\xff',word,token);add([key],key);add([(key[0],word^1,token)],key)
 rng=random.Random(0x154cd10)
 for i in range(512):
  key=(rng.randbytes(rng.randrange(129)),rng.getrandbits(32),rng.getrandbits(64));records=[]
  for j in range(i%13):records.append(key if j==i%7 else (rng.randbytes(len(key[0])),key[1]^(j%3==0),key[2]^(j%3==1)))
  add(records,key)
 return rows

def verify(rustc,output):
 _exact_path_or_text(rustc, "rustc")
 _exact_path_or_text(output, "output")
 rustc=Path(rustc).resolve();output=Path(output)
 if rustc.is_relative_to(ROOT/'artifacts') or hashlib.sha256(rustc.read_bytes()).hexdigest() in {SHA256,'3b7179cd967d1b13b683e05debfc685ad4c750e918226402d5d575eff1c0459f','89338207c793d80ac2fba75bb0d36c659e2cabc87a94e61a57ba532b8d212e31'}:raise ValueError('Captured artifact cannot be a compiler')
 version=subprocess.run([str(rustc),'-Vv'],check=True,capture_output=True,text=True).stdout;require(version.startswith('rustc 1.94.1 '),'Pinned Rust1.94.1 required')
 data=(ROOT/BINARY).read_bytes();original=native_record(data);code=engine.Image(data).read(0x154cd10,299)
 output.mkdir(parents=True,exist_ok=False);source=(CRATE/'src/lib.rs').read_text(encoding='utf8')
 flags=['--crate-name','node115_ready_identity','--edition=2024','--crate-type=lib','--emit=obj','--target=x86_64-unknown-linux-gnu','-C','opt-level=3','-C','panic=abort','-C','codegen-units=1','-C','debuginfo=0','-C','lto=off','-C','no-vectorize-loops','-C','no-vectorize-slp']
 def build(name,text):
  d=output/name;d.mkdir();s=d/'lib.rs';s.write_text(text,encoding='utf8',newline='\n');obj=d/'own.o';subprocess.run([str(rustc),*flags,str(s),'-o',str(obj)],check=True,capture_output=True);return obj
 first=build('first',source);second=build('repeat',source);require(first.read_bytes()==second.read_bytes(),'Repeated own objects differ');m,body,ins=own_machine(first)
 fixtures=corpus();evaluations=0;stream=[]
 for records,key in fixtures:
  row=dict(rows=[dict(bytes_hex=x[0].hex(),word=x[1],token=x[2]) for x in records],key=dict(bytes_hex=key[0].hex(),word=key[1],token=key[2]));stream.append(row)
  for counter,enabled in ((0,1),((1<<63)-2,1),(engine.MASK,0),(engine.MASK,2)):
   expected=project(code,records,key,counter,enabled);require(expected['selected_path'],'Outside native cut')
   words=[1,int(expected['value']),counter]
   for offset in range(8):require(evaluate(m,records,key,counter,enabled,offset)==words,'Own scan/state projection mismatch');evaluations+=1
 refusals=[]
 for counter in ((1<<63)-1,engine.MASK):
  require(evaluate(m,[],(b'',0,0),counter,1)==[0],'Own domain refusal changed');refusals.append(dict(counter=counter,scope='Own API refusal only; native failure route unqualified'))
 k=(b'abc',0x89abcdef,0xfedcba9876543210);no=(b'abx',k[1],k[2]);wrongword=(b'abc',k[1]^1,k[2]);wrongtag=(b'abc',k[1],k[2]^1)
 cases=[([],k,0,1),([k],k,0,1),([no,k],k,(1<<63)-2,1),([no],k,0,1),([wrongword],k,0,1),([wrongtag],k,0,1),([k],k,(1<<63)-1,1),([k],k,0,0)]
 changes=[('enabled','enabled != 1','enabled == 1'),('borrow_bound','counter >= (1u64 << 63) - 1','counter > (1u64 << 63) - 1'),('token','row.token != key.token','row.token == key.token'),('word','row.word != key.word','row.word == key.word'),('byte_equality','read_volatile() != key.bytes','read_volatile() == key.bytes'),('match_result','if equal { return Some(true); }','if equal { return Some(false); }'),('raw_word_offset','(row.add(16) as *const u32)','(row.add(20) as *const u32)')]
 controls=[]
 for name,before,after in changes:
  require(source.count(before)==1,'Mutation anchor changed');obj=build(name,source.replace(before,after));cm,cb,_=own_machine(obj);witness=None
  for records,key,counter,enabled in cases:
   expected=project(code,records,key,counter,enabled);words=[1,int(expected['value']),counter] if expected['selected_path'] else [0];a=evaluate(cm,records,key,counter,enabled)
   if a!=words:witness=dict(counter=counter,enabled=enabled,expected=words,changed=a);break
  require(witness is not None,'Compiled source corruption survived');controls.append(dict(name=name,rejected=True,own_code_sha256=hashlib.sha256(cb).hexdigest(),**witness))
 native_controls=[];image=engine.Image(data);expected=project(code,[k],k,7,1)
 for name,offset,value in [('enabled_value',0x11,b'\x02'),('record_token_offset',0xcd,b'\x20'),('record_word_offset',0xd4,b'\x14'),('record_length_offset',0xdb,b'\x00'),('input_token_offset',0xa1,b'\x10'),('borrow_limit',0x6d,(0).to_bytes(8,'little'))]:
  cp=bytearray(code);cp[offset:offset+len(value)]=value;changed=project(cp,[k],k,7,1);require(changed!=expected,'Native operand control inactive');mut=bytearray(data);off=image.off(0x154cd10+offset,len(value));mut[off:off+len(value)]=value
  try:native_record(bytes(mut))
  except ValueError:pass
  else:raise ValueError('Mutated native admitted')
  native_controls.append(dict(name=name,va=hex(0x154cd10+offset),rejected=True,expected=expected,changed=changed))
 corpus_bytes=('\n'.join(json.dumps(x,sort_keys=True) for x in stream)+'\n').encode()
 result=dict(target_sha256=SHA256,native=original,source_sha256={n:hashlib.sha256((CRATE/n).read_bytes()).hexdigest() for n in ('Cargo.toml','Cargo.lock','src/lib.rs')},checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),native_model_sha256=hashlib.sha256(Path(native.__file__).read_bytes()).hexdigest(),shared_engine_sha256=hashlib.sha256(Path(engine.__file__).read_bytes()).hexdigest(),compiler_version=version,compiler_sha256=hashlib.sha256(rustc.read_bytes()).hexdigest(),flags=flags,fixtures=len(fixtures),corpus_sha256=hashlib.sha256(corpus_bytes).hexdigest(),state_pairs=4,alignments=8,evaluations=evaluations,mismatches=0,own_api_refusals=refusals,compiled_source_controls=controls,native_operand_controls=native_controls,own_code_bytes=len(body),own_code_instructions=len(ins),own_code_sha256=hashlib.sha256(body).hexdigest(),own_objects_reproducible=True,captured_executed=False,target_code_identity_measured=False,limits=original['limits'])
 (output/'rust-validation.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf8',newline='\n')
 (output/'corpus.jsonl').write_bytes(corpus_bytes)
 (output/'own-rust.capstone.txt').write_text('\n'.join(f'{i.address-0x100000:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n',encoding='utf8',newline='\n')
 for row in original['owners']:(output/(row['role']+'.capstone.txt')).write_text('\n'.join(row['export'])+'\n',encoding='utf8',newline='\n')
 return result

if __name__=='__main__':
 import argparse
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--rustc',required=True);p.add_argument('--out',required=True);a=p.parse_args();r=verify(a.rustc,a.out);print(json.dumps(dict(fixtures=r['fixtures'],evaluations=r['evaluations'],mismatches=r['mismatches'])))
