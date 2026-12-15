"""Compare only independently compiled Rust with the native nonce-ring relation."""
from pathlib import Path
import hashlib,itertools,json,random,subprocess,time
import evm_amount_scale as engine
import nonce_ordering_static as native
ROOT=Path(__file__).resolve().parents[1]
CRATE=ROOT/'src/node115-nonce-ring'
PACKET=ROOT/'research/work-items/RE-001-node115-nonce-ring-rust'
class NoExternalMemory:
    def in_rodata(self,*args): return False
    def read(self,*args): raise engine.Unmodelled('Only initialized own RAM is permitted')
def own_machine(path):
    _exact_path_or_text(path, "path")
    _exact_tables()
    data=Path(path).read_bytes()
    if len(data)<64:raise ValueError("Truncated own Rust object")
    if data[:6]!=b'\x7fELF\x02\x01' or int.from_bytes(data[16:18],'little')!=1 or int.from_bytes(data[18:20],'little')!=62:
        raise ValueError('Expected our Linux x86-64 relocatable Rust object')
    image=engine.Image(data)
    if any(name.startswith(('.rela.text','.rel.text')) for name in image.sec):
        raise ValueError('External code relocations are not supported')
    text=[(name,section) for name,section in image.sec.items() if name.startswith('.text') and section[2]]
    if len(text)!=1 or text[0][0]!='.text.node115_nonce_ring_is_ordered':
        raise ValueError('Exactly one known Rust scalar section required')
    _,(_,offset,size)=text[0];body=data[offset:offset+size]
    from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_OP_REG,CS_OP_IMM,CS_OP_MEM
    cs=Cs(CS_ARCH_X86,CS_MODE_64);cs.detail=True
    instructions=list(cs.disasm(body,0x100000));rows=[]
    if sum(i.size for i in instructions)!=len(body):raise ValueError('Incomplete own-object decoding')
    for ins in instructions:
        operands=[]
        for op in ins.operands:
            if op.type==CS_OP_REG:
                register,width=engine.REGS[ins.reg_name(op.reg)]
                operands.append(('r',register,width))
            elif op.type==CS_OP_IMM:operands.append(('i',op.imm))
            elif op.type==CS_OP_MEM:
                if ins.reg_name(op.mem.base)=='rip':raise ValueError('External data reference')
                base=engine.REGS[ins.reg_name(op.mem.base)][0] if op.mem.base else None
                index=engine.REGS[ins.reg_name(op.mem.index)][0] if op.mem.index else None
                operands.append(('m',op.size,base,index,op.mem.scale,op.mem.disp))
            else:raise ValueError('Unsupported operand')
        if ins.mnemonic=='call':raise ValueError('Opaque compiled helper call')
        rows.append((ins.address,ins.mnemonic,tuple(operands),ins.address+ins.size))
    return engine.Machine(rows,NoExternalMemory(),{}),body,instructions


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
    _exact_path(CRATE, "crate")
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")

def evaluate(machine,values,head,count,offset=0):
    if type(values) not in (list, tuple):
        raise ValueError("values must be an exact list or tuple")
    for _method in ("reset", "setreg", "store", "run"):
        if not callable(getattr(machine, _method, None)):
            raise ValueError("machine must be an exact machine")
    _exact_tables()
    capacity=len(values)
    if type(offset) is not int or not 0<=offset<8:raise ValueError('Synthetic alignment offset must be0..7')
    if any(type(v) is not int or not 0<=v<1<<64 for v in values):raise ValueError('Raw u64 storage values required')
    if type(head) is not int or type(count) is not int:raise ValueError('Raw integer metadata required')
    native.obligations(capacity,head,count)
    machine.reset();machine.setreg(engine.RSP,engine.STACK_TOP)
    machine.store(engine.STACK_TOP,8,engine.RET_MAGIC)
    pointer=engine.BUFFER+offset
    for i,value in enumerate(values):machine.store(pointer+8*i,8,value)
    for r,v in ((engine.RDI,pointer),(engine.RSI,capacity),(engine.RDX,head),(engine.RCX,count)):
        machine.setreg(r,v)
    if machine.run(0x100000,limit=20000)!=engine.RET_MAGIC:raise ValueError('Own Rust failed to return')
    if machine.known[engine.RAX]&255!=255:raise ValueError('Unset own result')
    value=machine.regs[engine.RAX]&255
    if value not in (0,1):raise ValueError('Nonboolean own result')
    return bool(value)

def bind_native(data):
    _exact_image_data(data)
    _exact_tables()
    if len(data)!=105896032 or hashlib.sha256(data).hexdigest()!=native.SHA:
        raise ValueError('Expected captured node115 identity')
    record=native.analyze(data)
    parameters=[native.parameters(data,a) for a in native.BRANCHES]
    if any(p!=[0x72,0x72] for p in parameters):
        raise ValueError('Native strict unsigned predicates changed')
    return record,parameters[0]

def fixtures():
    _exact_tables()
    edges=(0,1,0x7fffffffffffffff,0x8000000000000000,0xffffffffffffffff)
    for capacity in range(5):
        for values in itertools.product(edges,repeat=capacity):
            for head in range(capacity or 1):
                for count in range(capacity+1):
                    yield 'exhaustive',values,head,count
    # Stable, explicitly specified generator, independent of Python RNG versions.
    state=115
    for capacity in range(1,33):
        for head in range(capacity):
            for count in range(capacity+1):
                random_values=[]
                for _ in range(count):
                    state=(state*6364136223846793005+1442695040888963407)&((1<<64)-1)
                    random_values.append(state)
                for logical in (list(range(count)),[0]*count,list(reversed(range(count))),random_values):
                    physical=[(1<<64)-1]*capacity
                    for i,value in enumerate(logical):physical[(head+i)%capacity]=value
                    yield 'layouts',physical,head,count

def verify(rustc,output):
    _exact_path_or_text(rustc, "rustc")
    _exact_path_or_text(output, "output")
    _exact_tables()
    rustc=Path(rustc).resolve();output=Path(output).resolve()
    # A captured image must never be launched as a mistaken compiler path.
    captured={'3b7179cd967d1b13b683e05debfc685ad4c750e918226402d5d575eff1c0459f',
              'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
              '89338207c793d80ac2fba75bb0d36c659e2cabc87a94e61a57ba532b8d212e31'}
    if rustc.is_relative_to(native.ROOT/'artifacts') or hashlib.sha256(rustc.read_bytes()).hexdigest() in captured:
        raise ValueError('Captured artifact cannot be a compiler')
    version=subprocess.run([str(rustc),'-Vv'],check=True,capture_output=True,text=True).stdout
    if not version.startswith('rustc 1.94.1 '):raise ValueError('Direct Rust 1.94.1 required')
    output.mkdir(parents=True,exist_ok=False)
    source=(CRATE/'src/lib.rs').read_text(encoding='utf8')
    flags=['--crate-name','node115_nonce_ring','--edition=2024','--crate-type=lib','--emit=obj',
           '--target=x86_64-unknown-linux-gnu','-C','opt-level=2','-C','panic=abort',
           '-C','codegen-units=1','-C','debuginfo=0','-C','lto=off']
    def build(name,text):
        folder=output/name;folder.mkdir();path=folder/'lib.rs'
        path.write_text(text,encoding='utf8',newline='\n');obj=folder/'nonce-ring.o'
        subprocess.run([str(rustc),*flags,str(path),'-o',str(obj)],check=True,capture_output=True)
        return obj
    first=build('first',source);second=build('independent',source)
    if first.read_bytes()!=second.read_bytes():raise ValueError('Repeated own objects differ')
    machine,body,instructions=own_machine(first)
    original,params=bind_native(native.TARGET.read_bytes())
    started=time.monotonic();counts={'exhaustive':0,'layouts':0};max_steps=0
    for group,values,head,count in fixtures():
        expected=native.ordered(params,values,head,count)
        actual=evaluate(machine,values,head,count)
        if actual!=expected:raise ValueError('Compiled Rust ring predicate mismatch')
        counts[group]+=1;max_steps=max(max_steps,machine.steps)
    unaligned=0
    for capacity in range(9):
        for head in range(capacity or 1):
            for count in range(capacity+1):
                for logical in (list(range(count)),[1]*count,list(reversed(range(count)))):
                    values=[(1<<64)-1]*capacity
                    for i,value in enumerate(logical):values[(head+i)%capacity]=value
                    expected=native.ordered(params,values,head,count)
                    for offset in range(8):
                        if evaluate(machine,values,head,count,offset)!=expected:
                            raise ValueError('Unaligned own Rust ring mismatch')
                        max_steps=max(max_steps,machine.steps);unaligned+=1
    counts['unaligned']=unaligned
    controls=[]
    for name,old,new,values,head,count in (
        ('equal','previous >= current','previous > current',[1,1],0,2),
        ('wrap','previous >= current','index != 0 && previous >= current',[0,1],1,2),
        ('first_pair','count - 1','count - 2',[2,1],0,2)):
        if source.count(old)!=1:raise ValueError('Review changed source and controls')
        changed=source.replace(old,new);obj=build(name,changed);mutant,_,_=own_machine(obj)
        expected=native.ordered(params,values,head,count);actual=evaluate(mutant,values,head,count)
        if expected==actual:raise ValueError('Compiled source control was not detected')
        controls.append(dict(control=name,source_sha256=hashlib.sha256(changed.encode()).hexdigest(),
                             object_sha256=hashlib.sha256(obj.read_bytes()).hexdigest(),
                             values=values,head=head,count=count,expected=expected,actual=actual,rejected=True))
    # The checker must not silently fill missing synthetic storage with zero.
    machine.reset();machine.setreg(engine.RSP,engine.STACK_TOP)
    machine.store(engine.STACK_TOP,8,engine.RET_MAGIC)
    for register,value in ((engine.RDI,engine.BUFFER),(engine.RSI,2),(engine.RDX,0),(engine.RCX,2)):
        machine.setreg(register,value)
    try:machine.run(0x100000)
    except engine.Unmodelled as error:
        if 'unset memory' not in str(error):raise
    else:raise ValueError('Uninitialized synthetic storage was accepted')
    record=dict(target_sha256=native.SHA,native_record=original,
                source_sha256={n:hashlib.sha256((CRATE/n).read_bytes()).hexdigest()
                               for n in ('Cargo.toml','Cargo.lock','src/lib.rs')},
                checker_source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                native_binder_sha256=hashlib.sha256(Path(native.__file__).read_bytes()).hexdigest(),
                native_spec_sha256=native.SPEC_SHA,
                evaluator_source_sha256=hashlib.sha256(Path(engine.__file__).read_bytes()).hexdigest(),
                compiler_version=version.strip().splitlines(),compiler_flags=flags,
                compiler_executable_sha256=hashlib.sha256(rustc.read_bytes()).hexdigest(),
                own_bytes=len(body),own_instructions=len(instructions),own_code_sha256=hashlib.sha256(body).hexdigest(),
                own_object_sha256=hashlib.sha256(first.read_bytes()).hexdigest(),own_object_reproducible=True,
                evaluation_counts=counts,mismatches=0,max_steps=max_steps,
                seconds=round(time.monotonic()-started,3),compiled_source_controls=controls,
                unset_storage_rejected=True,captured_binary_executed=False,target_code_identity_measured=False,
                scope='Conditional strict adjacent-u64 invariant under valid ring metadata/storage only. Original providers, layouts, output/error ABI, replay policy and full component recovery remain open.')
    (output/'rust-validation.json').write_text(json.dumps(record,indent=2)+'\n',encoding='utf8',newline='\n')
    lines=['Own compiled Rust, function-relative offsets; not captured target code.']
    lines.extend(f'{i.address-0x100000:#x} {i.bytes.hex():30} {i.mnemonic} {i.op_str}'.rstrip() for i in instructions)
    (output/'own-rust.capstone.txt').write_text('\n'.join(lines)+'\n',encoding='utf8',newline='\n')
    return record

if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rustc',type=Path,required=True)
    parser.add_argument('--out-dir',type=Path,required=True)
    args=parser.parse_args();record=verify(args.rustc,args.out_dir)
    print(json.dumps({k:record[k] for k in ('evaluation_counts','mismatches','own_object_reproducible')}))
