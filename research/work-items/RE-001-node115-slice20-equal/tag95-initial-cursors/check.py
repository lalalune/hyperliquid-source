"""RE-010 #3914. Compare register values at paired conditional branches."""
import hashlib
from pathlib import Path
import subprocess as sp
import sys
import capstone as cs

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
sha = lambda b: hashlib.sha256(b).hexdigest()


def images(obj):
    node = Path('artifacts/node/115/hl-node')
    data = node.read_bytes()
    if not (sha(data) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
        raise AssertionError()
    print(sha(data), cs.__version__)
    frames = sp.check_output(['readelf','-wf',node], text=True).splitlines()
    table = sp.check_output(['objdump','-t',obj], text=True).splitlines()
    for symbol,base,end,call,length in [
        ('4same',0x4e55ff0,0x4e56693,0x4e07b61,1619),
        ('5order',0x4e5c5a0,0x4e5cc94,0x4e02e2d,1699)]:
        fde, = [l for l in frames if f'pc={base:016x}..{end:016x}' in l]
        edge, = md.disasm(data[call-4096:call-4091], call)
        if not (edge.mnemonic == 'call' and edge.operands[0].imm == base):
            raise AssertionError()
        row, = [l for l in table if ' F ' in l and symbol in l]
        print(fde,hex(call),edge.bytes.hex(),edge.op_str,row)
        pos,_,_,section,size,_ = row.split()
        out = obj.with_suffix('.bin')
        sp.check_call(['objcopy','-O','binary','-j',section,obj,out])
        raw = out.read_bytes()
        if not (int(pos,16)==0 and len(raw)==length==int(size,16)):
            raise AssertionError()
        original = data[base-4096:end-4096]
        print('full', len(original),sha(original),length,sha(raw))
        yield symbol,base,original,raw


def decode(blob):
    body = {i.address:i for i in md.disasm(blob,0)}
    if not (sum(i.size for i in body.values()) == len(blob)):
        raise AssertionError()
    return body


def reg(i,o):
    if not (o.type==1):
        raise AssertionError()
    name = i.reg_name(o.reg)
    if o.size==8:
        return name
    if not (o.size in (2,4)):
        raise AssertionError()
    return name[:-1] if name[1].isdigit() else 'r'+name[-2:]


def block(body,pc,state,stops,visited):
    effects = []
    flags = None
    for _ in range(64):
        if pc in stops:
            return effects, stops[pc], []
        visited.add(pc)
        i = body[pc]
        pc += i.size
        op = i.mnemonic
        if op=='nop':
            continue
        if op=='jmp':
            pc = i.operands[0].imm
            continue
        if op.startswith('j'):
            yes,no = i.operands[0].imm,pc
            if not (flags is not None and op in ('je','jne','jb','jae')):
                raise AssertionError()
            if not (flags[0]=='cmp' or op in ('je','jne')):
                raise AssertionError()
            return effects, (op in ('jb','jae'),flags), ([no,yes] if op in ('jne','jae') else [yes,no])

        def read(o):
            if o.type==1:
                v = state[reg(i,o)]
                return v if o.size==8 else ('low',o.size,v)
            if o.type==2:
                return o.imm
            m = o.mem
            if not (m.base and not m.segment and not m.index):
                raise AssertionError()
            v = ('load',o.size,state[i.reg_name(m.base)],m.disp)
            effects.append(v)
            return v

        dst = i.operands[0]
        if op in ('cmp','test'):
            flags = (op,*(read(o) for o in i.operands))
            continue
        name = reg(i,dst)
        if op=='xor':
            if not (dst.size==4 and i.operands[1].reg==dst.reg):
                raise AssertionError()
            state[name] = 0
            flags = None
        elif op in ('movzx','mov'):
            src = i.operands[1]
            if not ((dst.size,src.size)==((4,2) if op=='movzx' else (8,8))):
                raise AssertionError()
            state[name] = read(src)
        else:
            if not (op in ('and','inc','add','sub') and dst.size==8):
                raise AssertionError()
            state[name] = (op,state[name],*(read(o) for o in i.operands[1:]))
            flags = ('zero',state[name])
    raise AssertionError('unterminated block')


def paired(bodies,starts,stops,inputs,outputs,show):
    # Forget expressions across branches. Keep only proven equalities.
    todo = [(*starts,tuple(tuple(zip(names,range(len(names)))) for names in inputs))]
    seen = set()
    visited = [set(),set()]
    exits = set()
    while todo:
        item = todo.pop()
        if item in seen:
            continue
        seen.add(item)
        a,b,relation = item
        states = [{r:('v',v) for r,v in pairs} for pairs in relation]
        x,y = [block(body,pc,s,end,used) for body,pc,s,end,used in
               zip(bodies,(a,b),states,stops,visited)]
        if not (x[:2]==y[:2]):
            raise AssertionError((hex(a),hex(b),x,y))
        if show:
            print('pair',hex(a),hex(b),x[:2],list(zip(map(hex,x[2]),map(hex,y[2]))))
        if not x[2]:
            exits.add(x[1])
            if x[1]=='ready':
                left,right = [[s[r] for r in names] for s,names in zip(states,outputs)]
                if not (left==right):
                    raise AssertionError((left,right))
            continue
        ids = {}
        relation = tuple(tuple((r,ids.setdefault(v,len(ids))) for r,v in sorted(s.items()))
                         for s in states)
        todo.extend((u,v,relation) for u,v in zip(x[2],y[2]))
    if not (exits==set(stops[0].values())):
        raise AssertionError()
    return visited,len(seen)


def check(base,original,raw,starts,ends,inputs,outputs):
    bodies = list(map(decode,(original,raw)))
    def run(show):
        return paired(bodies,starts,ends,inputs,outputs,show)
    visited,count = run(True)
    controls = 0
    for n,(body,used,blob) in enumerate(zip(bodies,visited,(original,raw))):
        for pc in sorted(used):
            i = body[pc]
            print(hex(pc+(0 if n else base)),i.bytes.hex(),i.mnemonic,*([i.op_str] if i.op_str else []))
            if i.mnemonic in ('jb','jae','je','jne'):
                field = i.imm_offset-1
            elif i.disp_size and i.mnemonic!='nop':
                field = i.disp_offset
            else:
                continue
            altered = bytearray(i.bytes)
            altered[field] ^= 1
            body[pc], = md.disasm(bytes(altered),pc)
            try:
                run(False)
            except AssertionError:
                controls += 1
            else:
                raise AssertionError(('missed',hex(pc)))
            finally:
                body[pc] = i
        print('region',n,len(used),sum(body[p].size for p in used))
    print('paired states',count,'controls',controls)


if __name__=='__main__':
    for symbol,base,t,c in images(Path(sys.argv[1])):
        rows = [
            (0x93,0x93,0x2b5,0x235,'rbx r14 r10 r12','rbx r14 r10 r12'),
            (0x109,0xf9,0x423,0x3f3,'rdi r11 rcx r15','rdx r11 rcx r15')
        ] if symbol=='4same' else [
            (0xc6,0xc6,0x1f2,0x1e2,'rbx r13 rbp rax','rbx r13 rbp rax'),
            (0x306,0x2f6,0x466,0x434,'r12 r14 r15 rax','r15 r14 r12 rax')]
        for side,(a,b,x,y,u,v) in enumerate(rows):
            err = 64-15*side
            stops = [{x:'ready',len(t)-err:'panic'},{y:'ready',len(c)-err:'panic'}]
            outputs = [u.split(),v.split()]
            check(base,t,c,(a,b),stops,[r[:3] for r in outputs],outputs)
