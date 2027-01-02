"""Static RE-010 #3914. Reuse the placed compiler and target instruction evaluators."""
import contextlib
import io
from pathlib import Path
import runpy
import sys
import subprocess as sp

family = Path(__file__).resolve().parents[1]
frames = sp.check_output(["readelf","-wf","artifacts/node/115/hl-node"],text=True).splitlines()
def guards(blob, base, md, missing):
    from collections import defaultdict
    ins = list(md.disasm(blob,base))
    if not (sum(i.size for i in ins)==len(blob)):
        raise AssertionError()
    index = {i.address:j for j,i in enumerate(ins)}
    pred = defaultdict(set)
    for i in ins:
        if i.mnemonic.startswith('j'):
            if not (i.operands[0].type==2 and i.operands[0].imm in index):
                raise AssertionError()
            pred[i.operands[0].imm].add(i.address)
        if i.mnemonic not in ('jmp','ret','ud2'):
            pred[i.address+i.size].add(i.address)
    masks = [j for j,i in enumerate(ins) if i.mnemonic=='and' and i.op_str.endswith(', 7')]
    if not (len(masks)==5):
        raise AssertionError()
    dead = set()
    for j in masks[:4]:
        k = max(x for x in range(j) if ins[x].mnemonic=='test')
        h = ins[k].op_str.split(',')[0]
        tmp = ins[j].op_str.split(',')[0]
        if not (ins[k].op_str==f'{h}, {h}' and ins[k+1].mnemonic=='je'):
            raise AssertionError()
        if not (ins[j+1].mnemonic=='je' and ins[j].op_str==f'{tmp}, 7'):
            raise AssertionError()
        if not (ins[j].operands[0].size==ins[k].operands[0].size==8 and h!=tmp):
            raise AssertionError()
        before = ins[k+2:j]
        if not ([i.mnemonic for i in before] in (['mov','mov'],['lea','add','mov'])):
            raise AssertionError()
        if not (sum(i.op_str==f'{tmp}, {h}' for i in before)==1):
            raise AssertionError()
        if not (all(i.operands[0].size==8 and i.op_str.split(',')[0]!=h for i in before)):
            raise AssertionError()
        if not (sum(i.op_str.split(',')[0]==tmp for i in before)==1):
            raise AssertionError()
        q = index[ins[j+1].operands[0].imm]
        copy,cmp,br = ins[q:q+3]
        if not (copy.mnemonic=='mov' and copy.op_str.endswith(', '+h)):
            raise AssertionError()
        if not (cmp.mnemonic=='cmp' and cmp.op_str==f'{h}, 8' and br.mnemonic in ('jae','jb')):
            raise AssertionError()
        path = ins[k:j+2]+ins[q:q+3]
        for prev,cur in zip(path,path[1:]):
            if not (pred[cur.address]=={prev.address}):
                raise AssertionError()
        if not (ins[k+1].operands[0].imm!=ins[k+2].address):
            raise AssertionError()
        if br.mnemonic=='jae':
            skip = ins[q+3]
            if not (skip.mnemonic=='jmp' and pred[skip.address]=={br.address}):
                raise AssertionError()
            dead.add(skip.address)
            path.append(skip)
        else:
            if not (br.operands[0].imm != br.address+br.size):
                raise AssertionError()
        for i in path:
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
        # Exhaust the unsigned failure interval. Discarding either guard
        # or weakening mask 7 to 6 admits a concrete counterexample.
        def witness(zero, mask, limit):
            return [x for x in range(limit) if (x or not zero) and x&mask==0]
        mask = ins[j].operands[1].imm
        limit = cmp.operands[1].imm
        if not (witness(True,mask,limit)==[]):
            raise AssertionError()
        if not (witness(False,mask,limit)==[0]):
            raise AssertionError()
        if not (witness(True,mask^1,limit)==[1]):
            raise AssertionError()
        if not (witness(True,mask,limit+1)==[8]):
            raise AssertionError()
    if not (dead=={i.address for i in ins if i.address in missing and
                  i.address<base+len(blob)-64 and i.mnemonic!='nop'}):
        raise AssertionError()
    print('excluded jumps',sorted(map(hex,dead)),'guard controls',12)

def equality():
    import struct
    import subprocess as sp
    r = runpy.run_path(str(family/'tag95-records/replay.py'))
    obj = Path(sys.argv[1])
    out = obj.with_suffix('.same')
    row, = [l for l in sp.check_output(['objdump','-t',obj],text=True).splitlines()
            if ' F ' in l and '4same' in l]
    section = row.split()[3]
    sp.check_call(['objcopy','-O','binary','-j',section,obj,out])
    blob = bytearray(out.read_bytes())
    if not (r['sha'](blob)=='8fe307527be67911968e236fed6e4b1ed20aaad2ddb3cddd0a08e5e66082960c'):
        raise AssertionError()
    base = r['end']-len(blob)
    rel = sp.check_output(['objdump','-r','-j',section,obj],text=True)
    fields = [int(l.split()[0],16) for l in rel.splitlines() if 'unwrap_failed' in l]
    if not (fields == [0x61c,0x62b,0x63a,0x647]):
        raise AssertionError()
    for off in fields:
        struct.pack_into('<i',blob,off,0x64df830-(base+off+4))
    t = r['decode'](r['target'])
    r['decode'].__globals__['start'] = base
    return dict(r=r,t=t,s=r['decode'](bytes(blob)),base=base,linked=blob)

for name in ('native','order'):
    with contextlib.redirect_stdout(io.StringIO()) as log:
        edge = equality() if name == "native" else runpy.run_path(str(family/f'tag95-{name}-edges/edges.py'))
    r = edge['r']
    print(name,r['digest'],r['cs'].__version__,r['sha'](log.getvalue().encode()))
    order = name == 'order'
    fde, = [l for l in frames if "pc=%016x..%016x"%(r["start"],r["end"]) in l]
    print(fde)
    fixtures = (r['ref'] if order else r)['fixtures']
    def trial(code,base):
        r['decide'].__globals__['start'] = base
        seen = set()
        prior = [r['decide'](code,a,b,img,seen) for a,b,img in fixtures()]
        cold = set(code)-seen
        print('prior',len(prior),len(seen),len(code))
        empty = (2,32,32,32,32,0,0,0,0)
        one = (2,32,64,32,32,0,0,0,0)
        broken = (2,32,32,0,64,0,0,0,0)
        results = []
        for a,b in [(broken,empty),(broken,one),(one,broken),(empty,broken)]:
            trace = set()
            v = r['decide'](code,a,b,bytearray(128),trace)
            print(a[:5],b[:5],v,[hex(x) for x in sorted(trace-seen)])
            seen.update(trace)
            results.append(v)
        for i in r["md"].disasm(r["target"] if base==r["start"] else bytes(edge["linked"]),base):
            if i.address in cold & seen:
                print("new",hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
        if not (len(cold & seen)==2):
            raise AssertionError()
        print('remaining',len(code)-len(seen),[(hex(x),code[x][0]) for x in code if x not in seen])
        return prior,results,set(code)-seen
    a = trial(r['code'] if order else edge['t'],r['start'])
    b = trial(edge['code'] if order else edge['s'],edge['base'])
    if not (a[:2] == b[:2]):
        raise AssertionError()
    if not (a[1]==([0,255,1,255] if order else [1,0,0,0])):
        raise AssertionError()
    for blob,base,missing in [(r["target"],r["start"],a[2]),(bytes(edge["linked"]),edge["base"],b[2])]:
        print(hex(base),len(blob),r["sha"](blob))
        guards(blob,base,r["md"],missing)
