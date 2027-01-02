"""RE-010 #3914. Compare final cursor CFGs to independent Rust objects."""
import hashlib
from pathlib import Path
import re
import subprocess as sp
import sys
import capstone as cs

node = Path('artifacts/node/115/hl-node')
data = node.read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
if not (sha(data) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
print(sha(data), cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
obj = Path(sys.argv[1])
frames = sp.check_output(['readelf','-wf',node], text=True).splitlines()
table = sp.check_output(['objdump','-t',obj], text=True).splitlines()


def decode(blob, base):
    ins = list(md.disasm(blob, base))
    if not (sum(i.size for i in ins) == len(blob)):
        raise AssertionError()
    return ins


def compare(blob, base, entry, order, target, show=False):
    end = base + len(blob)
    body = decode(blob, base)
    tail = [i for i in body if entry <= i.address < end-64]
    if not (tail[0].address == entry and tail[-1].address + tail[-1].size == end-64):
        raise AssertionError()
    live = [i for i in tail if i.mnemonic != 'nop']
    at = {i.address:n for n,i in enumerate(live)}
    # Last two location loads in the independently checked error suffix.
    at.update({end-34:'count-error', end-21:'parent-error'})
    incoming = [(i.address, at[i.operands[0].imm]) for i in body
                if i.address < entry and i.mnemonic.startswith('j')
                and entry <= i.operands[0].imm < end-64]
    if show:
        print('incoming', [(hex(a),b) for a,b in incoming])
        for i in tail:
            print(hex(i.address), i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip())
    seq = []
    for n,i in enumerate(live):
        op = i.op_str
        if i.mnemonic.startswith('j'):
            op = at[i.operands[0].imm]
        elif target and i.mnemonic != 'pop':
            if order:
                mapping = {'r12':'r15','r15':'r12','r15d':'r12d'}
            else:
                mapping = {'rdi':'rdx','rdx':'rsi','edx':'esi'}
                # Only the uninterrupted eight-load chain has a temporary.
                if len(live)-11 <= n < len(live)-3:
                    k = n - (len(live)-11)
                    dst = 'rdi' if k == 7 else 'rdx'
                    src = 'rdi' if k == 0 else 'rdx'
                    if not ((i.mnemonic,op) == ('mov', f'{dst}, qword ptr [{src} + 0x140]')):
                        raise AssertionError()
                    mapping['rdx'] = 'rdx'
            op = re.sub(r'\b\w+\b', lambda m:mapping.get(m[0],m[0]), op)
        seq.append((i.mnemonic,op))
    return seq, [v for _,v in incoming], live


for symbol,start,end,call,entry,offset,length in [
    ('4same',0x4e55ff0,0x4e56693,0x4e07b61,0x4e5655c,0x515,1619),
    ('5order',0x4e5c5a0,0x4e5cc94,0x4e02e2d,0x4e5cb54,0x560,1699)]:
    fde, = [l for l in frames if f'pc={start:016x}..{end:016x}' in l]
    edge, = decode(data[call-4096:call-4091], call)
    if not (edge.mnemonic == 'call' and edge.operands[0].imm == start):
        raise AssertionError()
    print(fde,hex(call),edge.bytes.hex(),edge.op_str)
    row, = [l for l in table if ' F ' in l and symbol in l]
    print(row)
    pos,_,_,section,size,_ = row.split()
    out = obj.with_suffix('.bin')
    sp.check_call(['objcopy','-O','binary','-j',section,obj,out])
    raw = out.read_bytes()
    if not (int(pos,16)==0 and len(raw)==length==int(size,16)):
        raise AssertionError()
    original = data[start-4096:end-4096]
    print('full', len(original),sha(original),length,sha(raw))
    order = symbol == '5order'
    a,ia,ta = compare(original,start,entry,order,True,True)
    b,ib,tb = compare(raw,0,offset,order,False,True)
    if not (a == b and ia == ib):
        raise AssertionError((ia,ib,[(x,y) for x,y in zip(a,b) if x!=y]))
    controls = 0
    for i in tb:
        if i.mnemonic.startswith('j') and i.mnemonic!='jmp':
            field = i.imm_offset-1
        elif i.disp_size:
            field = i.disp_offset
        else:
            continue
        bad = bytearray(raw)
        bad[i.address+field] ^= 1
        if not (compare(bytes(bad),0,offset,order,False)[0] != a):
            raise AssertionError()
        controls += 1
    print(symbol,'extents',end-64-entry,length-64-offset,'instructions',len(a),
          'identical encodings',sum(x.bytes==y.bytes for x,y in zip(ta,tb)),
          'edges',sum(m.startswith('j') for m,_ in a),'controls',controls)
