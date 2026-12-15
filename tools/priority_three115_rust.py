"""Node115 defined three-byte normal projection, not original ABI or decoder."""
from pathlib import Path
import hashlib,itertools,json,struct,subprocess
import evm_amount_scale as engine
import priority_prefix_static as native
from fde_extents import eh_frame_records
ROOT=Path(__file__).resolve().parents[1]
BINARY='artifacts/node/115/hl-node'
SHA256='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CRATE=ROOT/'src/node115-priority-three'
PACKET=ROOT/'research/work-items/RE-014-priority-three-115'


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

def require(ok,message):
    _exact_bool(ok, "ok")
    _exact_str(message, "message")
    if not ok:raise ValueError(message)
class NoExternalMemory:
    def in_rodata(self,*args):return False
    def read(self,*args):raise engine.Unmodelled('Only initialized synthetic own-code RAM')

def own_machine(path):
    _exact_path_or_text(path, "path")
    _exact_tables()
    data = Path(path).read_bytes()
    if len(data) < 64:
        raise ValueError('Truncated own Rust object')
    if data[:6] != b'\x7fELF\x02\x01' or int.from_bytes(data[16:18], 'little') != 1 or int.from_bytes(data[18:20], 'little') != 62:
        raise ValueError('Expected our Linux x86-64 relocatable Rust object')
    image = engine.Image(data)
    if any((name.startswith(('.rela.text', '.rel.text')) for name in image.sec)):
        raise ValueError('External code relocations are not supported')
    text = [(name, section) for name, section in image.sec.items() if name == '.text.node115_priority_probe' and section[2]]
    if len(text) != 1 or text[0][0] != '.text.node115_priority_probe':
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

def evaluate(m,cursor,count,values):
    _exact_obj(m, "m")
    _exact_int(cursor, "cursor", 1 << 128, -(1 << 128))
    _exact_int(count, "count", 1 << 128, -(1 << 128))
    _exact_tuple(values, "values", 3)
    for _v in values:
        _exact_int(_v, "value", 1 << 128, -(1 << 128))
    m.reset();m.setreg(engine.RSP,engine.STACK_TOP);m.store(engine.STACK_TOP,8,engine.RET_MAGIC)
    saved={r:0x1122334400000000+r for r in (engine.RBX,engine.RBP,engine.R12,engine.R13,engine.R14,engine.R15)}
    for r,v in saved.items():m.setreg(r,v)
    for r,v in zip((engine.RDI,engine.RSI,engine.RDX,engine.RCX,engine.R8,engine.R9),(engine.BUFFER,cursor,count,*values)):m.setreg(r,v)
    require(m.run(0x100000,limit=5000)==engine.RET_MAGIC,'Own code return failed')
    for r,v in saved.items():require(m.known[r]==engine.MASK and m.regs[r]==v,'Saved register changed')
    flag=m.load(engine.BUFFER,8)
    return [m.load(engine.BUFFER+8*i,8) for i in range(9)] if flag else [0]

def own_expected(cursor,count,values):
    _exact_int(cursor, "cursor", 1 << 128, -(1 << 128))
    _exact_int(count, "count", 1 << 128, -(1 << 128))
    _exact_tuple(values, "values", 3)
    for _v in values:
        _exact_int(_v, "value", 1 << 128, -(1 << 128))
    if cursor==0 or cursor>engine.MASK-3 or count>engine.MASK-3:return [0]
    bits=[int.from_bytes(struct.pack('<d',value),'little') for value in values]
    return [1,cursor+3,count+3,0,0,*bits,0]


def corpus():
    _exact_tables()
    seen=set();rows=[]
    def add(t):
        if t not in seen:seen.add(t);rows.append(t)
    for t in [(0,0,0),(7,11,13),(255,255,255)]:add(t)
    for v in range(256):
        for channel in range(3):add(tuple(v if i==channel else 0 for i in range(3)))
        add((v,v,v));add((v,255-v,v^85))
    state=0x1839480
    for _ in range(8192):
        values=[]
        for _ in range(3):state=(state*6364136223846793005+1442695040888963407)&engine.MASK;values.append((state>>32)&255)
        add(tuple(values))
    return rows

def native_projection(prefix,cursor,count,values):
    """Selected literal/dataflow equations, no captured-PC or register stepping."""
    _exact_data_mutable(prefix)
    _exact_int(cursor, "cursor", 1 << 128, -(1 << 128))
    _exact_int(count, "count", 1 << 128, -(1 << 128))
    _exact_tuple(values, "values", 3)
    for _v in values:
        _exact_int(_v, "value", 1 << 128, -(1 << 128))
    require(cursor!=0 and cursor<=engine.MASK-3 and 0<=count<=engine.MASK-3,'Outside native qualified state cut')
    require(len(values)==3 and all(type(v)is int and 0<=v<256 for v in values),'Three raw u8 values required')
    for at,h in [(0xdb,'498d46'),(0xf1,'4d8d67'),(0x102,'b9'),(0x10e,'41be'),(0x114,'4c0f45f1'),(0x12d,'b8'),(0x136,'31c9'),(0x13c,'480f45c8'),(0x140,'4c8937'),(0x148,'48894f10'),(0x151,'f20f115720'),(0x156,'f20f115f28'),(0x15b,'f20f114f30'),(0x160,'44887f38')]:
        b=bytes.fromhex(h);require(prefix[at:at+len(b)]==b,'Qualified dataflow opcode changed')
    gates=native.numeric_certificate(prefix)
    if values[0] not in gates[0]['accepted_u8'] or values[1] not in gates[1]['accepted_u8']:return dict(selected_path=False,reason='numeric-gate')
    cursor_step=prefix[0xde];count_step=prefix[0xf4]
    if cursor_step!=3:return dict(selected_path=False,reason='cursor/end mismatch')
    first_status=int.from_bytes(prefix[0x103:0x107],'little');initial=int.from_bytes(prefix[0x110:0x114],'little');first_bound=prefix[0x10d]
    second_status=int.from_bytes(prefix[0x12e:0x132],'little');second_bound=prefix[0x13b]
    control_a=first_status if first_status!=first_bound else initial
    control_b=second_status if second_status!=second_bound else 0
    bits=[int.from_bytes(struct.pack('<d',v),'little') for v in values]
    return dict(selected_path=True,probe_words=[1,cursor+cursor_step,count+count_step,control_a,control_b,*bits,0])

def native_record(data):
    _exact_data(data)
    _exact_tables()
    require(len(data)==105896032 and hashlib.sha256(data).hexdigest()==SHA256,'Wrong node115 target')
    report=native.analyze(data);retained=json.loads((native.PACKET/'records.json').read_bytes());require(report==retained,'Retained native certificate changed')
    image=engine.Image(data);_,frames=eh_frame_records(data)
    from capstone import Cs,CS_ARCH_X86,CS_MODE_64
    cs=Cs(CS_ARCH_X86,CS_MODE_64);owners=[]
    _,ro,rs=image.section('.rela.dyn');require(rs%24==0 and ro+rs<=len(data),'Truncated relocations');relocs=list(struct.iter_unpack('<QQq',data[ro:ro+rs]))
    for start,end,slot in native.OWNERS:
        fs=[f for f in frames if f['start']==start];require(len(fs)==1 and fs[0]['end']==end,'Unique complete owner FDE required')
        require(not any(f['start']<end and f['end']>start and f!=fs[0] for f in frames),'Overlapping native FDE')
        prefix=image.read(start,native.PREFIX_SIZE);epilogue=image.read(start+0x25e,15);body=image.read(start,end-start);ins=list(cs.disasm(body,start))
        require(sum(i.size for i in ins)==len(body) and len(ins)==267,'Complete native export changed')
        rows=[r for r in relocs if r[0]==slot];require(len(rows)==1 and rows[0][1]==8,'Unique diagnostic relocation writer required')
        selected=[i for i in ins if i.address<start+native.PREFIX_SIZE or start+0x25e<=i.address<start+0x26d]
        require(not any(i.mnemonic=='call' for i in selected),'Call on qualified cut')
        expected={start+x for x in native.BRANCHES}|{start+0x164}
        require({i.address for i in ins if i.address<start+native.PREFIX_SIZE and i.mnemonic.startswith(('j','loop','ret','call'))}==expected,'Qualified transfer set changed')
        for x in (0,1,255):require(native_projection(prefix,4096,7,(x,x,x))['selected_path'],'Normal-path witness failed')
        owners.append(dict(start=hex(start),end=hex(end),bytes=len(body),instructions=len(ins),body_sha256=hashlib.sha256(body).hexdigest(),prefix_sha256=hashlib.sha256(prefix).hexdigest(),epilogue_sha256=hashlib.sha256(epilogue).hexdigest(),export=[f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins]))
    return dict(target_sha256=SHA256,existing_certificate=report,owners=owners,normal_combination_domain=256**3,normal_path_helpers=0,defined_projection_only=True,unqualified_native_bytes=['output+8..15 incoming XMM4','output+24..31 incoming XMM0','padding/other bytes'],limits='Exactly three readable byte values, nonnull/nonwrapping cursor/end=p+3, count<=MAX-3 and valid nonaliasing stack/state/output. Original type/ABI, other lengths, errors/helpers, callers, protocol and full component remain unclosed.')

def verify(rustc,output):
    _exact_path_or_text(rustc, "rustc")
    _exact_path_or_text(output, "output")
    _exact_tables()
    rustc=Path(rustc).resolve();output=Path(output)
    if rustc.is_relative_to(ROOT/'artifacts') or hashlib.sha256(rustc.read_bytes()).hexdigest() in {SHA256,'3b7179cd967d1b13b683e05debfc685ad4c750e918226402d5d575eff1c0459f','89338207c793d80ac2fba75bb0d36c659e2cabc87a94e61a57ba532b8d212e31'}:raise ValueError('Captured artifact cannot be a compiler')
    version=subprocess.run([str(rustc),'-Vv'],check=True,capture_output=True,text=True).stdout;require(version.startswith('rustc 1.94.1 '),'Pinned Rust1.94.1 required')
    data=(ROOT/BINARY).read_bytes();original=native_record(data);prefix=engine.Image(data).read(native.OWNERS[0][0],native.PREFIX_SIZE)
    output.mkdir(parents=True,exist_ok=False);source=(CRATE/'src/lib.rs').read_text(encoding='utf8')
    flags=['--crate-name','node115_priority_three','--edition=2024','--crate-type=lib','--emit=obj','--target=x86_64-unknown-linux-gnu','-C','opt-level=3','-C','panic=abort','-C','codegen-units=1','-C','debuginfo=0','-C','lto=off','-C','no-vectorize-loops','-C','no-vectorize-slp']
    def build(name,text):
        d=output/name;d.mkdir();s=d/'lib.rs';s.write_text(text,encoding='utf8',newline='\n');obj=d/'own.o';subprocess.run([str(rustc),*flags,str(s),'-o',str(obj)],check=True,capture_output=True);return obj
    first=build('first',source);second=build('repeat',source);require(first.read_bytes()==second.read_bytes(),'Repeated own objects differ');machine,body,instructions=own_machine(first)
    values=corpus();evaluations=0
    for triple in values:
        for cursor in (4096,4097,1<<40):
            for count in (0,1,engine.MASK-3):
                expected=native_projection(prefix,cursor,count,triple);require(expected['selected_path'],'Outside certified path')
                require(evaluate(machine,cursor,count,triple)==expected['probe_words'],'Own defined projection mismatch');evaluations+=1
    refusals=[]
    for cursor,count in [(0,0),(engine.MASK-2,0),(4096,engine.MASK-2),(engine.MASK,engine.MASK)]:
        require(evaluate(machine,cursor,count,(0,0,0))==[0],'Own API domain refusal changed');refusals.append(dict(cursor=cursor,count=count,scope='Own API refusal only; native behavior unqualified'))
    changes=[('exponent','1023 + exponent','1022 + exponent'),('cursor','cursor.checked_add(3)','cursor.checked_add(2)'),('counter','count.checked_add(3)','count.checked_add(2)'),('control','control_words: [0, 0]','control_words: [1, 0]'),('marker','marker: 0','marker: 1'),('first_value','integer_binary64(input[0])','integer_binary64(input[0].wrapping_add(1))'),('order','integer_binary64(input[1])','integer_binary64(input[0])')]
    controls=[]
    for name,before,after in changes:
        require(source.count(before)==1,'Mutation anchor changed');obj=build(name,source.replace(before,after));m,b,_=own_machine(obj);witness=None
        for triple in values[:3]:
            a=evaluate(m,4096,7,triple);e=native_projection(prefix,4096,7,triple)['probe_words']
            if a!=e:witness=dict(values=list(triple),expected=e,changed=a);break
        require(witness is not None,'Compiled source mutation survived');controls.append(dict(name=name,rejected=True,own_body_sha256=hashlib.sha256(b).hexdigest(),**witness))
    native_controls=[]
    patches=[('first_gate',0x65,(512).to_bytes(4,'little')),('second_gate',0xb8,(512).to_bytes(4,'little')),('count_step',0xf4,b'\x02'),('cursor_step',0xde,b'\x02'),('control_init',0x110,(1).to_bytes(4,'little')),('second_status',0x12e,(3).to_bytes(4,'little'))]
    base=native.OWNERS[0][0];image=engine.Image(data)
    for name,offset,value in patches:
        changed=bytearray(data);off=image.off(base+offset,len(value));changed[off:off+len(value)]=value
        try:native_record(bytes(changed))
        except ValueError:pass
        else:raise ValueError('Mutated native admitted')
        cp=bytes(changed[image.off(base,native.PREFIX_SIZE):image.off(base,native.PREFIX_SIZE)+native.PREFIX_SIZE]);a=native_projection(cp,4096,7,(7,11,13));e=native_projection(prefix,4096,7,(7,11,13));require(a!=e,'Native dataflow mutation inactive')
        native_controls.append(dict(name=name,va=hex(base+offset),values=[7,11,13],expected=e,changed=a,rejected=True))
    result=dict(target_sha256=SHA256,native=original,source_sha256={n:hashlib.sha256((CRATE/n).read_bytes()).hexdigest() for n in ('Cargo.toml','Cargo.lock','src/lib.rs')},checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),native_model_sha256=hashlib.sha256(Path(native.__file__).read_bytes()).hexdigest(),shared_engine_sha256=hashlib.sha256(Path(engine.__file__).read_bytes()).hexdigest(),compiler_version=version,compiler_sha256=hashlib.sha256(rustc.read_bytes()).hexdigest(),flags=flags,unique_triples=len(values),state_pairs=9,evaluations=evaluations,mismatches=0,own_api_refusals=refusals,compiled_source_controls=controls,native_operand_controls=native_controls,own_code_bytes=len(body),own_code_instructions=len(instructions),own_code_sha256=hashlib.sha256(body).hexdigest(),own_objects_reproducible=True,captured_executed=False,target_code_identity_measured=False,scope='New logical defined-word/state projection of the helper-free exact-three-u8 normal cut. Original incoming XMM payloads/padding, result ABI, other lengths/errors, callers and protocol are excluded; own out-of-cut refusals are not native error claims. The16777216 domain is algebraic/separable, not executed count.')
    (output/'rust-validation.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf8',newline='\n')
    (output/'own-rust.capstone.txt').write_text('\n'.join(f'{i.address-0x100000:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in instructions)+'\n',encoding='utf8',newline='\n')
    for row in original['owners']:(output/(row['start']+'.capstone.txt')).write_text('\n'.join(row['export'])+'\n',encoding='utf8',newline='\n')
    return result

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--rustc',required=True);p.add_argument('--out',required=True);a=p.parse_args();r=verify(a.rustc,a.out);print(json.dumps(dict(unique_triples=r['unique_triples'],evaluations=r['evaluations'],mismatches=r['mismatches'],compiled_controls=len(r['compiled_source_controls']),native_controls=len(r['native_operand_controls']))))
