"""Compare terminal literal results with the #115 slow path and sink."""
from pathlib import Path
from hashlib import sha256
import runpy
import sys
import capstone as cs

if not __debug__:
    raise RuntimeError("assertions required")
root = Path(__file__).resolve().parents[1]
m = runpy.run_path(str(root/'compare.py'))
image = m['cd'].Image(m['elf'].NODE,True)
md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail = True
sink = 0x477e5c0
frame = image.frame(sink)
assert frame['range']==276 and not frame['lsda']
body = image.read(sink,276)
assert m['sha'](body)=='17da7d9bf180ba7aeb551ee5980eeede3b1ecd6803e6910f4fcb35220e7c5fb1'
print(cs.__version__,m['sha'](image.blob),hex(sink),frame['bytes'],m['sha'](body))
decoder = image.read(m['DEC'],m['SIZE'])
assert m['sha'](decoder)=='10a9048db35784eedbcd3273dff3b2c159163a9cc0b8fc080c8d4b09a6c7ab92'
ins = {i.address:i for i in md.disasm(decoder,m['DEC'])}
for addr in (0x477fa06,0x477fa0a,0x477fc00,0x477fc05,0x477fc09,0x477fc0f,
             0x477fc20,0x477fc2d,0x477fc33,0x477fc3e,0x477fc41,0x477fc46,
             0x477fc76,0x477fc79,0x477fc7f,0x477fc83,0x477fc88,0x477fc8b,
             0x477fc8e,0x477fc93,0x477fca5,0x477fcaf,0x477fccc,0x478008a,
             0x4780093,0x4780096):
    i = ins[addr]
    print(hex(addr),i.bytes.hex(),i.mnemonic,i.op_str)
assert ins[0x477fc8e].operands[0].imm == sink
assert [ins[p].op_str for p in (0x477fc88,0x477fc8b)] == ['rdx, r15','rcx, r15']
ops = {i.address:i for i in md.disasm(body,sink)}
for pc,i in ops.items():
    print(hex(pc),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip())
call = ops[0x477e670]
assert image.slots[call.address+call.size+call.operands[0].mem.disp]=='memcpy'
assert ops[0x477e67c].op_str=='rbx, rcx' and ops[0x477e681].op_str=='qword ptr [rdi + 0x10], rbx'

def copy(n, corrupt=False):
    # At the first terminal token the sink position is zero. Both
    # count arguments equal n. Interpret the size dispatch and pairs
    # of source loads / destination stores between +0x3a and +0xa7.
    src = bytes((37*j+13)%256 for j in range(n))
    out = [None]*n
    spans = []
    pc = 0x477e5fa if n else 0x477e67c
    while pc != 0x477e67c:
        if pc == 0x477e667:
            spans.append('memcpy')
            out[:] = src
            break
        i = ops[pc]
        pc += i.size
        if i.mnemonic=='cmp':
            assert i.op_str.startswith('rdx, ')
            threshold = i.operands[1].imm
        elif i.mnemonic in ('je','jae','jmp'):
            if {'je':n==threshold,'jae':n>=threshold,'jmp':True}[i.mnemonic]:
                pc = i.operands[0].imm
        else:
            assert i.mnemonic in ('mov','movzx','movups')
            store = ops[pc]
            pc += store.size
            assert store.mnemonic in ('mov','movups')
            def offset(op,base):
                assert op.type==cs.CS_OP_MEM and i.reg_name(op.mem.base)==base
                assert not op.mem.index or i.reg_name(op.mem.index)=='rdx'
                return op.mem.disp+(n*op.mem.scale if op.mem.index else 0)
            s = offset(i.operands[1],'rsi')
            d = offset(store.operands[0],'rax')
            width = i.operands[1].size
            assert width==store.operands[0].size
            assert (i.reg_name(i.operands[0].reg),store.reg_name(store.operands[1].reg)) in {
                ('r8d','r8b'),('r8d','r8w'),('esi','si'),('r8d','r8d'),
                ('esi','esi'),('r8','r8'),('rsi','rsi'),('xmm0','xmm0')}
            assert 0<=s<=n-width and 0<=d<=n-width
            if corrupt and spans:
                d = 0
            out[d:d+width] = src[s:s+width]
            spans.append((s,d,width))
    assert None not in out
    return bytes(out),spans

cases = Path(sys.argv[1]).read_bytes()
print('rust',sha256(cases).hexdigest())
lines = []
for n in [*range(35),269,270,271,524,525,526]:
    data,spans = copy(n)
    print(n,spans,data.hex() or '-')
    for cap in (n,n+39,n-1):
        if cap<0:
            continue
        # cmp r15, rax / ja after remaining capacity = prefix - position.
        outcome = 'output' if n>cap else f'{min(n,cap)} x{data.hex()}'
        lines.append(f'case {n} {cap} {outcome}\n')
assert len(lines)==122 and ''.join(lines).encode()==cases
print('82 successes, 40 capacity errors')
for n in (3,7,16,32):
    try:
        copy(n,True)
    except AssertionError:
        print('rejected displaced tail',n)
    else:
        raise AssertionError(n)
