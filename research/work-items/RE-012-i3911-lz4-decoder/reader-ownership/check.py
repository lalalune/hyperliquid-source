"""Compare the Rust event model with static paths in both placed readers."""
from pathlib import Path
from struct import unpack_from
from itertools import product
import runpy
import sys
import capstone as cs

if not __debug__:
    raise RuntimeError('assertions required')
root = Path(__file__).resolve().parents[1]
proof = (root/'reader-call-sites/offline.log').read_text(encoding="utf-8").splitlines()
md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail = True
err = 1 << 63
print('capstone',cs.__version__)
fixtures = {}


def reader(kind, slot, saved, out, clock, after):
    p = Path('research/work-items/RE-006-i3911-transport-dec24-'+kind)
    m = runpy.run_path(str(p/'verify.py'))
    if 'base' in m:
        m = vars(m['base'])
    nat = m['Native']()
    nat.facts()
    (a,body,refs,constants), = m['load']()
    data = nat.bodies[a]
    _, mapping = m['verify_body'](nat,a,data,body,refs)
    m['verify_constants'](nat,a,mapping,constants)
    print(kind,m['sha'](nat.im.blob),hex(a),m['sha'](data))
    ins = {i.address:i for i in md.disasm(data,a)}
    def edge(name, dst):
        row, = [r for r in refs if name in r['symbol']]
        pc = a+row['offset']-2
        assert nat.relative[row['destination']] == dst
        line, = [s for s in proof if s.startswith(f'{name} {pc:#x} {dst:#x} ')]
        return pc,int(line.split()[-1],16)
    decoder,dp = edge('decode_block',0x477f8c0)
    recorder,rp = edge('Compression6record',0x47855c0)
    assert ins[clock].op_str == '0x5c842e0'
    assert nat.relative[0x64df4a0] == 0x635de30
    assert [ins[a+j].op_str for j in (22,25,30,40)] == [
        'rbx, rsi', f'qword ptr [rsp + {out:#x}], rdi', f'rax, {err:#x}',
        f'qword ptr [rsp + {saved:#x}], rax']
    assert ins[decoder-8 if slot == 0xc0 else decoder-5].op_str == f'rdi, [rsp + {slot:#x}]'
    used = {a+j for j in (22,25,30,40)} | {decoder-8 if slot == 0xc0 else decoder-5}

    def trace(mode,n,d,flag,mutation='',spare=0):
        nc,dc = n+spare if n else 0,d+2*spare if d else 0
        bad = mode == 'Error'
        regs = {'rbx':0x1000,'rsp':0x2000,'rax':'exception','r14':'unused','r15':'unused'}
        mem = {0x1060:nc,0x1068:'input',0x1070:n,0x1049:flag,0x1040:0x5000,
               0x2000+slot:err if bad else dc,0x2008+slot:'error' if bad else 'output',
               0x2010+slot:d,0x2000+saved:err,0x2000+out:0x3000}
        def key(op):
            if op.type == cs.CS_OP_REG:
                return i.reg_name(op.reg)
            assert op.type == cs.CS_OP_MEM and not op.mem.index
            return regs[i.reg_name(op.mem.base)]+op.mem.disp
        def read(op):
            if op.type == cs.CS_OP_IMM:
                return op.imm & ((1<<64)-1)
            k = key(op)
            return regs[k] if isinstance(k,str) else mem[k]
        def write(op,v):
            k = key(op)
            (regs if isinstance(k,str) else mem)[k] = v
        events,route = [],[]
        pc = dp if mode == 'DecoderUnwind' else decoder+6
        for _ in range(80):
            used.add(pc)
            route.append(hex(pc))
            i = ins[pc]
            op = i.operands
            nxt = pc+i.size
            if pc == clock:
                # Abstract the two time helpers and scalar time conversion.
                nxt = after
            elif i.mnemonic in ('mov','movabs'):
                write(op[0],read(op[1]))
            elif i.mnemonic == 'add':
                write(op[0],read(op[0])+read(op[1]))
            elif i.mnemonic in ('cmp','test'):
                x,y = map(read,op)
                eq = x == y if i.mnemonic == 'cmp' else (x & y) == 0
                if mutation == 'tag' and y == err:
                    eq = not eq
            elif i.mnemonic in ('je','jne','jmp'):
                if i.mnemonic == 'jmp' or (i.mnemonic == 'je') == eq:
                    nxt = read(op[0])
            elif i.mnemonic == 'xor':
                assert i.op_str == 'edx, edx'
                regs['rdx'] = 0
            elif i.mnemonic == 'call':
                if pc == recorder:
                    assert regs['rdi'] == 0x5020
                    events.append(f"record({regs['rsi']},{regs['rdx']})")
                    if mode == 'RecorderUnwind':
                        regs['rax'] = 'exception'
                        nxt = dp if mutation == 'pad' else rp
                elif i.op_str == '0x63f0a50':
                    assert regs['rdi'] == 'exception' and mem[0x1049] == 0 and mem[0x1048] == 2
                    events.append('poison-resume')
                    break
                else:
                    assert i.bytes[:2] == b'\xff\x15' and nxt+unpack_from('<i',i.bytes,2)[0] == 0x64df4a0
                    ptr = regs['rdi']
                    assert regs['rdx'] == 0 and regs['rsi'] == {'input':nc,'output':dc}[ptr] != 0
                    events.append('free-'+ptr)
                for reg in ('rdi','rsi','rdx','rcx'):
                    regs.pop(reg,None)
            elif i.mnemonic == 'pop' or i.op_str.startswith('rsp,'):
                raise AssertionError('missed state write')
            else:
                raise AssertionError((hex(pc),i.mnemonic,i.op_str))
            if mem.get(0x1048) == 1:
                assert mem[0x1049] == 0
                if mem[0x3000] == err:
                    assert mem[0x3008] == 'error'
                    events.append('ready-err')
                else:
                    assert (mem[0x3000],mem[0x3008],mem[0x3010]) == (dc,'output',d)
                    events.append('ready-ok')
                break
            pc = nxt
        else:
            raise AssertionError('unfinished path')
        return ' '.join(events),' '.join(route)

    for args,want in fixtures.items():
        got,route = trace(*args)
        assert trace(*args,spare=7) == (got,route)
        assert got == want,(args,got,want)
        print(*args,got,route)
    print('spare capacity paths agree',len(fixtures))
    for name,args in [('pad',('RecorderUnwind',9,37,1)),('tag',('Success',9,37,1))]:
        try:
            got,_ = trace(*args,mutation=name)
        except (AssertionError,KeyError):
            got = 'invalid state'
        assert got != fixtures[args]
        print('control',name,got)
    for pc in sorted(used | {decoder}):
        i = ins[pc]
        print(hex(pc),i.bytes.hex(),i.mnemonic,i.op_str)


for line in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines():
    mode,n,d,flag,events = line.split(' ',4)
    fixtures[mode,int(n),int(d),int(flag)] = events
assert set(fixtures) == {(m,n,d,f) for m,n,d,f in product(
    ['Success','Error','DecoderUnwind','RecorderUnwind'],[0,9],[0,37],[0,1])
    if (m == 'Success' or f) and (m in ('Success','RecorderUnwind') or not d)}
reader('frame-poll',0xc0,0x190,0x48,0x5ab58a9,0x5ab593d)
reader('listener-frame-poll',0x50,0x1a0,0x40,0x2b79b99,0x2b79c2a)
