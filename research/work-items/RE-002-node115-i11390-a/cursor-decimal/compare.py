"""Static path through panic Cursor, std Location and core decimal Display."""
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
from pathlib import Path
from runpy import run_path

root = Path(__file__).resolve().parent.parent


def replay(name):
    with redirect_stdout(StringIO()) as log:
        result = run_path(str(root/name/'compare.py'))
    if log.getvalue().encode() != (root/name/'offline.log').read_bytes():
        raise ValueError(name)
    print(name,sha256(log.getvalue().encode()).hexdigest())
    return result


pad = replay('padding-dispatch')
e = pad['e']
require, code, node, sec = (e[k] for k in ['require','code','node','sec'])
print('RE-002 #11390 Linux x86-64 #115',sha256(node).hexdigest())
std = replay('panic-cursor')
require(std['node']==node)
write = 0x1680500
e['check']('WRITE',sec[275].data(),sec[275].data(),code(write))
e['frame'](275,write)
for i,a in [(747,0x1688a20),(905,0x1689420)]:
    e['place'](i,a,pad['bindings'])

# Inspect the stack constructors, c0 decoder, callback tails and sink.
instructions = {}
for pc,lo,hi in [
    (0x5c80370,0x5c80474,0x5c804ec),(0x5ca7310,0x5ca7310,0x5ca7372),
    (write,0x1680590,0x16805b5),(write,0x1680652,0x168067a),
    (0x1688a20,0x1688aee,0x1688b14),(0x1689420,0x16894fd,0x1689523),
    (0x167e9d0,0x167e9d0,0x167ea88),(0x1686260,0x1686260,0x16862b4),
    (0x5ca5a90,0x5ca5aa5,0x5ca5b07)]:
    seq = [x for x in pad['md'].disasm(code(pc),pc) if lo<=x.address<hi]
    require(seq[0].address==lo and sum(x.size for x in seq)==hi-lo)
    for x in seq:
        instructions[x.address] = x
        print(hex(x.address),x.bytes.hex(),f'{x.mnemonic} {x.op_str}'.rstrip())


def ref(a):
    x = instructions[a]
    require('rip' in x.op_str)
    return a+x.size+x.disp


def relative(slot):
    dest, = [v for k,t,v in e['rows'] if k==slot and t==8]
    require(dest==std['ctx']['writers'][slot])
    print('RELATIVE',hex(slot),hex(dest))
    return dest


def defaults(a,n,indices):
    data = node[a:a+n]
    pos = 0
    args = []
    while pos<n:
        tag = data[pos]
        pos += 1
        if tag==0:
            require(pos==n and args==indices)
            return args
        if tag==0xc0:
            print('ARG',hex(a+pos-1),len(args))
            args.append(len(args))
        else:
            require(0<tag<128 and pos+tag<n)
            print('LITERAL',hex(a+pos),data[pos:pos+tag].hex())
            pos += tag
    raise ValueError('missing terminator')


table = ref(0x5c804cd)
require(table==0x64c2de8 and relative(table+24)==0x5ca5a90)
require(relative(table+32)==0x5cacd00)
require(relative(ref(0x5c804e6))==relative(ref(0x5ca7366))==write)
outer = defaults(ref(0x5c804d4),39,[0,1,2,3])
inner = defaults(ref(0x5ca735b),8,[0,1,2])
require(ref(0x5c804a7)==0x5ca7310)
require(ref(0x5c80482)==ref(0x5ca7339)==0x5ca7380)
# Frame-pointer displacements of RCX array bases and method stores.
for base,args,sites in [(0x5c804df,outer,[0x5c80489,0x5c8049f,0x5c804ae,0x5c804b6]),
                        (0x5ca7362,inner,[0x5ca7340,0x5ca734f,0x5ca7357])]:
    for index,site in zip(args,sites,strict=True):
        disp = instructions[site].disp
        require(disp==instructions[base].disp+16*index+8)
        print('CALLBACK',hex(site),index,disp,instructions[site].op_str)
flags = instructions[0x16805a8].operands[1].imm
require(flags==0x60000020 and flags>>32==0 and not flags & 0xa00000)
for load,call,pc in [(0x5c80498,0x168951d,0x1689420),(0x5ca7348,0x1688b0e,0x1688a20)]:
    require(relative(ref(load))==pc and relative(ref(call))==0x167e9d0)
    require(code(pc)[call-pc-15:call-pc]==bytes.fromhex('ba010000004889f7be0100000031c9'))
require(instructions[0x167ea59].operands[0].imm==0x1686260)
require(instructions[0x168627a].operands[0].imm==0x1686290)
require(instructions[0x1686293].operands[0].imm==0x16862a9)
require(instructions[0x167ea6a].disp==24)
for wrong in [table+32,0x64c2e30+24,0x64c2ec0+24]:
    require(relative(wrong)!=0x5ca5a90)
print('PASS wrong method, Vec and Stderr rejected, all compared core byte flips rejected')
