"""Compare only independently compiled Rust with the native nonce-ring relation."""
from pathlib import Path
import hashlib,itertools,json,random,subprocess,time
import evm_amount_scale as engine
import nonce_ordering_static as native
ROOT=Path(__file__).resolve().parents[1]
CRATE=ROOT/'src/node115-nonce-ring'
PACKET=ROOT/'research/work-items/RE-001-node115-nonce-ring-rust'
def _exact_json_value(value, path="$"):
    """Return value as an exact JSON value or refuse it.

    Evidence packets must not silently rewrite what the analysis
    produced: json.dumps by default emits the invalid JSON tokens
    NaN/Infinity, coerces non-string dict keys to strings (so 1 and
    True collide and one entry silently overwrites the other), and
    passes lone-surrogate escapes through to the packet file.  Only
    exact JSON values are accepted here; anything else is refused
    before any packet text is produced.
    """
    kind = type(value)
    if value is None or kind is bool or kind is int:
        return value
    if kind is float:
        if value != value or value in (float('inf'), float('-inf')):
            raise ValueError(
                "exact JSON packet refuses non-finite float at %s: %r"
                % (path, value))
        return value
    if kind is str:
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            raise ValueError(
                "exact JSON packet refuses lone surrogate at %s" % path)
        return value
    if kind is list or kind is tuple:
        return [_exact_json_value(item, "%s[%d]" % (path, index))
                for index, item in enumerate(value)]
    if kind is dict:
        exact = {}
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError(
                    "exact JSON packet refuses non-string key at %s: %r "
                    "(json.dumps would coerce it and colliding keys "
                    "would silently overwrite each other)" % (path, key))
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in key):
                raise ValueError(
                    "exact JSON packet refuses lone-surrogate key at %s"
                    % path)
            exact[key] = _exact_json_value(item, "%s.%s" % (path, key))
        return exact
    raise ValueError(
        "exact JSON packet refuses %s at %s: %r (it has no exact JSON "
        "form and must not be stringified into the packet)"
        % (kind.__name__, path, value))


def _exact_json_text(value, **kwargs):
    """json.dumps for evidence packets, with exactness enforced first.

    Well-formed packets render byte-for-byte as json.dumps rendered
    them; fabricated values are refused with ValueError instead of
    being written as invalid or lossy JSON.  A default= stringifier
    is dropped: after exact validation it could only mask a value
    that should have been refused.
    """
    kwargs.pop("default", None)
    kwargs["allow_nan"] = False
    return json.dumps(_exact_json_value(value), **kwargs)


class NoExternalMemory:
    def in_rodata(self,*args): return False
    def read(self,*args): raise engine.Unmodelled('Only initialized own RAM is permitted')
def own_machine(path):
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


def evaluate(machine,values,head,count,offset=0):
    # values is the raw u64 storage array, as in native.ordered: bytes
    # would be read as byte values, a dict by its keys and a set in
    # arbitrary order, none of which are nonce slots.
    if type(values) is not list and type(values) is not tuple:raise ValueError('values must be an exact list/tuple')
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
    if len(data)!=105896032 or hashlib.sha256(data).hexdigest()!=native.SHA:
        raise ValueError('Expected captured node115 identity')
    record=native.analyze(data)
    parameters=[native.parameters(data,a) for a in native.BRANCHES]
    if any(p!=[0x72,0x72] for p in parameters):
        raise ValueError('Native strict unsigned predicates changed')
    return record,parameters[0]

def fixtures():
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

# This exact addition is the only delta from the original measured source.
ARRAY_EXPORT = b'\nmod array_prefix;\npub use array_prefix::{ArrayPrefix, read_array_prefix};\n'

def measured_inputs():
    files = {n: (CRATE/n).read_bytes() for n in
             ('Cargo.toml','Cargo.lock','src/lib.rs','src/array_prefix.rs')}
    if hashlib.sha256(files['src/array_prefix.rs']).hexdigest() != (
            '5c5c6e9c7cdb2ed33ed5f2fdfc728df813b9ba206a9240c746fdde6f5626be73'):
        raise ValueError('Changed array_prefix module')
    source = files['src/lib.rs']
    if not source.endswith(ARRAY_EXPORT):
        raise ValueError('Unexpected nonce-ring module boundary')
    scalar = source[:-len(ARRAY_EXPORT)]
    measured = json.loads((PACKET/'migration-validation.json').read_bytes())['source_sha256']
    for name, data in (('src/lib.rs',scalar),('Cargo.toml',files['Cargo.toml']),('Cargo.lock',files['Cargo.lock'])):
        if hashlib.sha256(data).hexdigest()!=measured[name]:
            raise ValueError('Changed measured input: '+name)
    return files, scalar

def check_live_section(data, body):
    # The additional module has its own text and relocations. Never pass the
    # multi-function object to own_machine or relax that entry point.
    image = engine.Image(data)
    name = '.text.node115_nonce_ring_is_ordered'
    if any(prefix+name in image.sec for prefix in ('.rel','.rela')):
        raise ValueError('Relocated live ring predicate')
    _,offset,size = image.section(name)
    if data[offset:offset+size]!=body:
        raise ValueError('Live and isolated Rust ring predicates differ')

def verify(rustc,output,*,live_195=False):
    rustc=Path(rustc).resolve();output=Path(output).resolve()
    # A captured image must never be launched as a mistaken compiler path.
    captured={'3b7179cd967d1b13b683e05debfc685ad4c750e918226402d5d575eff1c0459f',
              'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
              '89338207c793d80ac2fba75bb0d36c659e2cabc87a94e61a57ba532b8d212e31'}
    if rustc.is_relative_to(native.ROOT/'artifacts') or hashlib.sha256(rustc.read_bytes()).hexdigest() in captured:
        raise ValueError('Captured artifact cannot be a compiler')
    version=subprocess.run([str(rustc),'-Vv'],check=True,capture_output=True,text=True).stdout
    release = '1.95.0' if live_195 else '1.94.1'
    if not version.startswith(f'rustc {release} '):raise ValueError(f'Direct Rust {release} required')
    inputs, scalar = measured_inputs()
    source = scalar.decode('utf8')
    output.mkdir(parents=True,exist_ok=False)
    flags=['--crate-name','node115_nonce_ring','--edition=2024','--crate-type=lib','--emit=obj',
           '--target=x86_64-unknown-linux-gnu','-C','opt-level=2','-C','panic=abort',
           '-C','codegen-units=1','-C','debuginfo=0','-C','lto=off']
    def build(name,text,*,full=False):
        folder=output/name;folder.mkdir();path=folder/'lib.rs'
        if full:
            (folder/'array_prefix.rs').write_bytes(inputs['src/array_prefix.rs'])
        path.write_bytes(text.encode('utf8') + (ARRAY_EXPORT if full else b''))
        obj=folder/'nonce-ring.o'
        subprocess.run([str(rustc),*flags,str(path),'-o',str(obj)],check=True,capture_output=True)
        return obj
    first=build('first',source);second=build('independent',source)
    if first.read_bytes()!=second.read_bytes():raise ValueError('Repeated own objects differ')
    machine,body,instructions=own_machine(first)
    live=build('live',source,full=True).read_bytes()
    if live!=build('live-independent',source,full=True).read_bytes():
        raise ValueError('Repeated live objects differ')
    check_live_section(live,body)
    if hashlib.sha256(body).hexdigest()!=json.loads((PACKET/'migration-validation.json').read_bytes())['own_code_sha256']:
        raise ValueError('Changed compiled predicate')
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
        changed=source.replace(old,new);obj=build(name,changed);mutant,mutant_body,_=own_machine(obj)
        full_mutant=build(name+'-live',changed,full=True).read_bytes()
        check_live_section(full_mutant,mutant_body)
        expected=native.ordered(params,values,head,count);actual=evaluate(mutant,values,head,count)
        if expected==actual:raise ValueError('Compiled source control was not detected')
        controls.append(dict(control=name,live_object_sha256=hashlib.sha256(full_mutant).hexdigest(),
                             live_source_sha256=hashlib.sha256(changed.encode()+ARRAY_EXPORT).hexdigest(),
                             source_sha256=hashlib.sha256(changed.encode()).hexdigest(),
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
                source_sha256={n:hashlib.sha256(scalar if n=='src/lib.rs' else inputs[n]).hexdigest()
                               for n in ('Cargo.toml','Cargo.lock','src/lib.rs')},
                live_source_sha256={n:hashlib.sha256(data).hexdigest() for n,data in inputs.items()},
                live_object_sha256=hashlib.sha256(live).hexdigest(),live_object_reproducible=True,
                live_code_equal=True,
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
    (output/'rust-validation.json').write_text(_exact_json_text(record,indent=2)+'\n',encoding='utf8',newline='\n')
    lines=['Own compiled Rust, function-relative offsets; not captured target code.']
    lines.extend(f'{i.address-0x100000:#x} {i.bytes.hex():30} {i.mnemonic} {i.op_str}'.rstrip() for i in instructions)
    (output/'own-rust.capstone.txt').write_text('\n'.join(lines)+'\n',encoding='utf8',newline='\n')
    return record

if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rustc',type=Path,required=True)
    parser.add_argument('--out-dir',type=Path,required=True)
    parser.add_argument('--live-195',action='store_true',help='use direct Rust 1.95.0 for the separate live replay')
    args=parser.parse_args();record=verify(args.rustc,args.out_dir,live_195=args.live_195)
    print(json.dumps({k:record[k] for k in ('evaluation_counts','mismatches','own_object_reproducible')}))
