"""Compile the adapter and independently place its method sections."""
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

assert __debug__
p = Path(__file__).parent
common = runpy.run_path(str(p.parent/'collector-last-row/check.py'))
run, node, sha, md = (common[k] for k in ('run','NODE','digest','MD'))
data = node.read_bytes()
assert sha(data) == common['SHA']
print('RE-001 #3906 node #115 Linux x86-64',sha(data))
for tool in ('rustc','objdump','readelf','objcopy'):
    print(run(tool,'--version').splitlines()[0])
for line in run('readelf','-SW',node).splitlines():
    if ' .text ' in line or ' .data.rel.ro ' in line:
        print(line)
        assert int(line.split()[3],16)-int(line.split()[4],16)==(4096 if ' .text ' in line else 8192)

tables = {0x649ffd0:0x50ed1c0,0x649ff88:0x50ed220}
string, char, drop = 0x50b5fc0,0x50ed0f0,0x50efea0
pending = {string,char,drop,*tables.values()}
bodies = {}
with subprocess.Popen(['readelf','-wf',node],stdout=subprocess.PIPE,text=True) as proc:
    for line in proc.stdout:
        if ' FDE ' not in line:
            continue
        a,b = (int(x,16) for x in line.split('pc=')[1].split('..'))
        if a not in pending:
            continue
        pending.remove(a)
        print(line.strip())
        bodies[a] = data[a-4096:b-4096]
        for op in md.disasm(bodies[a],a):
            print(hex(op.address),op.bytes.hex(),(op.mnemonic+' '+op.op_str).rstrip())
        assert op.address+op.size==b
    assert proc.wait()==0 and not pending
slots = {}
for line in run('readelf','-rW',node).splitlines():
    row = line.split()
    if len(row)==4 and row[2]=='R_X86_64_RELATIVE':
        slot,dest = int(row[0],16),int(row[3],16)
        if any(t<=slot<t+48 for t in tables) or slot==0x64df6f0:
            slots[slot]=dest
            print(line)
assert slots.pop(0x64df6f0)==0x1680500 and len(slots)==8
md.detail=True
for pc,expected in [(0x4fcd8bc,0x649ffd0)]:
    ins = next(md.disasm(data[pc-4096:pc-4096+7],pc))
    print('collector',hex(pc),ins.bytes.hex(),ins.mnemonic,ins.op_str)
    assert ins.mnemonic=='lea' and pc+ins.size+ins.disp==expected

def build(test):
    with tempfile.TemporaryDirectory() as tmp:
        obj,out = Path(tmp)/'probe.o', Path(tmp)/'out'
        cmd = ['rustc','--edition=2021','-O',p/'probe.rs']
        run(*cmd,'--crate-type=lib','--emit=obj','-o',obj)
        sections = {}
        for rec in run('objdump','-r',obj).split('RELOCATION RECORDS FOR [')[1:]:
            name,rows = rec.split(']:',1)
            if 'write_' not in name and not name.startswith('.data.rel.ro.') and 'drop_in_place' not in name:
                continue
            rel = [r.split() for r in rows.strip().splitlines()[1:] if r.strip()]
            run('objcopy','-O','binary','-j',name,obj,out)
            sections[name] = out.read_bytes(),rel
        if test:
            run(*cmd,'--test','-o',out)
            print(run(out).split('finished in')[0].strip())
        return sections

sections = build(True)
assert sections == build(False)
table, = [n for n in sections if n.startswith('.data.rel.ro.')]
header,rel = sections[table]
print(table,header.hex())
assert len(header)==48 and len(rel)==4
names = {}
for (off,kind,sym),pos,pattern in zip(rel,[0,24,32,40],['drop_in_place','write_str','write_char','write_fmt']):
    print(off,kind,sym)
    assert int(off,16)==pos and pattern in sym and kind=='R_X86_64_64'
    names[pos] = sym if sym.startswith('.text.') else '.text.'+sym
print('unmatched drop candidate',sections[names[0]])
assert sections[names[0]][0]!=bodies[drop]

def compare(pos,pc,vt):
    raw,rels = sections[names[pos]]
    expected = bodies[pc]
    print(hex(pc),'raw',raw.hex())
    fields = []
    for off,kind,sym in rels:
        print(off,kind,sym)
        assert sym.endswith('-0x0000000000000004')
        if kind=='R_X86_64_PLT32':
            assert 'probe6escape' in sym
            dest=0x50a3510
        elif kind=='R_X86_64_GOTPCREL':
            assert '4core3fmt5write' in sym
            dest=0x64df6f0
        else:
            assert kind=='R_X86_64_PC32' and sym.startswith(table+'-')
            dest=vt
        fields.append((int(off,16),dest))
    assert len(fields)==(2 if pos==40 else 1)
    def place(wrong=None):
        code=bytearray(raw)
        for off,dest in fields:
            assert code[off:off+4]==bytes(4)
            struct.pack_into('<i',code,off,dest+(wrong==off)-pc-off-4)
        return code
    placed = place()
    print('placed',placed.hex(),'raw equal',sum(a==b for a,b in zip(raw,expected)),len(expected))
    assert placed==expected
    for off,_ in fields:
        assert place(off)!=expected
    for i in range(len(expected)):
        bad = placed.copy()
        bad[i]^=1
        assert bad!=expected
    print('exact',len(placed),'wrong destination controls',len(fields))

compare(24,string,None)
compare(32,char,None)
for vt,fmt in tables.items():
    assert header==data[vt-8192:vt-8192+48]
    for pos,dest in [(0,drop),(24,string),(32,char),(40,fmt)]:
        assert slots[vt+pos]==dest
    compare(40,fmt,vt)
    other, = [t for t in tables if t!=vt]
    assert fmt+13+struct.unpack_from('<i',bodies[fmt],9)[0]!=other
    print('rejected sibling table',hex(other))
