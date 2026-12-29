"""Rebuild the successful owner result and follow the actual Take boundary."""
from contextlib import redirect_stdout
import io
from pathlib import Path
import runpy
import subprocess
import tempfile

here = Path(__file__).resolve().parent
prior = here.parent/'take-88-vector-pad'
log = io.StringIO()
with redirect_stdout(log):
    model = runpy.run_path(str(prior/'trace.py'))
assert log.getvalue() == (prior/'offline.log').read_text(encoding="utf-8")
s,r,e = (model[k] for k in ('s','r','e'))
print('node',s['sha'](s['elf']),'input replay',s['sha'](log.getvalue().encode()))
base = model['src'].split('#[no_mangle]\npub fn select')[0]
src = base + (here/'result.rs').read_text(encoding="utf-8")
def decode(va,n):
    data = s['body'](va,n)
    result = {i.address:i for i in e['md'].disasm(data,va)}
    assert sum(i.size for i in result.values())==n
    for a,i in result.items():
        if va==0x2eea5d0 or a>=0x2f1091e or a in (0x2f10651,0x2f1065c):
            print(hex(a),i.bytes.hex(),i.mnemonic,i.op_str or '-')
    return result

outer = decode(0x2f10640,1127)
take = decode(0x2eea5d0,308)
for a,slot,name in [(0x2f1095e,0x64df480,'6355830'),(0x2f10979,0x64df508,'memcpy@GLIBC_2.14'),
                    (0x2f10a50,0x64df498,'141e264'),(0x2f10a63,0x64e8b90,'2eeeee0')]:
    i = outer[a]
    assert i.mnemonic=='call' and i.address+i.size+i.disp==slot
    line, = [l for l in s['lines'] if l.startswith(f'{slot:016x} ')]
    print(line)
    if name.startswith('memcpy'):
        assert line.split()[2:]==['R_X86_64_GLOB_DAT','0000000000000000',name,'+','0']
    else:
        assert line.split()[2:]==['R_X86_64_RELATIVE',name]
for a,op in [(0x2f10651,'dword ptr [rsp + 0x24], r8d'),(0x2f10935,'r14, qword ptr [rsp + 0x58]'),
             (0x2f1094e,'r15, qword ptr [r13 + 0x10]'),(0x2f10955,'0x2f109cc'),
             (0x2f10957,'rbp, qword ptr [r13 + 8]'),(0x2f109cc,'r13d, 1'),
             (0x2f10970,'rdi, rax'),(0x2f10973,'rsi, rbp'),(0x2f10976,'rdx, r15'),
             (0x2f10984,'0x2f109d9'),(0x2f109d7,'0x2f10986'),
             (0x2f1098b,'rcx, r14, 0x58'),(0x2f109af,'qword ptr [rsp + 0x98], 0x1388'),
             (0x2f109c5,'0x2eea5d0'),(0x2f109f2,'qword ptr [rdx], r15'),
             (0x2f109f5,'qword ptr [rdx + 8], r13'),(0x2f109f9,'qword ptr [rdx + 0x10], r15'),
             (0x2f109fd,'qword ptr [rdx + 0x30], r14'),(0x2f10a0f,'qword ptr [rdx + 0x28], rax')]:
    assert outer[a].op_str==op,(hex(a),outer[a].op_str)
assert outer[0x2f10984].mnemonic=='je' and outer[0x2f109d7].mnemonic=='jne'
assert take[0x2eea6cc].op_str=='qword ptr [r14 + 0x10], r13'
assert (take[0x2eea679].operands[1].imm*11)%(1<<64)==1
def build(tmp,units):
    items = r['build'](tmp,units,src)
    obj,name,pair = r['get'](items,'finish')
    code,rels = pair
    print(code.hex(),rels)
    for i in e['md'].disasm(code,0):
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or '-')
    for j,fragment in enumerate(("from_iter_in_place","insertion_sort_shift_left","53drop_in_place")):
        rel, = [x for x in rels if fragment in x['symbol']]
        child, = [v for v in items if v[1]==rel["symbol"].removeprefix(".text.") and (not rel['symbol'].startswith('.text.') or v[0]==obj)]
        print("child",j,child[1],len(child[2][0]),child[2][1])
        raw,fields = child[2]
        if j==1:
            assert not fields
            e['measure'](s['body'],0x2eda1b0,child[2],raw)
        if j==2:
            addr = 0x2f12b90
            placed = e['place'](addr,child[2],[('Output',4,s['slice_va']),s['release'],s['release'],model['resume']])
            if units==6:
                e['measure'](s['body'],addr,child[2],placed)
            diff = [i for i,(x,y) in enumerate(zip(placed,s['body'](addr,92))) if x!=y]
            assert diff==([] if units==6 else [7,26,60,63,86])
            print('drop differences',diff)
        if j==0:
            target = s['body'](0x2eea5d0,308)
            print('Take object',raw.hex(),'target',target.hex())
            assert len(raw)==(316 if units==4 else 320)
            assert raw[:199]==target[:199] and raw[199]!=target[199]
            print('first difference',next(i for i,(x,y) in enumerate(zip(raw,target)) if x!=y))
    return pair
with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
    assert build(a,4)==build(b,4)
with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
    assert build(a,6)==build(b,6)
with tempfile.TemporaryDirectory() as tmp:
    tests = 'use std::collections::{BTreeMap,VecDeque};\n'+src[src.index('type Prefix ='):]
    limit = outer[0x2f109af].operands[1].imm
    assert outer[0x2f109fd].operands[0].mem.disp==48
    tests = tests.replace('n.min(5000)',f'n.min({limit})')
    for label,probe in [('normal',tests),('short',tests.replace('take(5000)','take(4999)')),
                        ('lost total',tests.replace('Answer { bytes, rows, total }',
                                                    'Answer { bytes, total: rows.len(), rows }'))]:
        Path(tmp,'tests.rs').write_text(probe, encoding="utf-8")
        cmd = 'rustc +1.95.0 -O -Coverflow-checks=yes --test tests.rs'
        print(cmd,label,s['sha'](probe.encode()))
        subprocess.run(cmd.split(),cwd=tmp,check=True)
        run = subprocess.run(['./tests','--nocapture'],cwd=tmp,text=True,capture_output=True)
        if label=='normal':
            assert run.returncode==0 and 'passed 90 result cases' in run.stdout
            print('passed 90 result cases')
        else:
            assert run.returncode==101 and 'assertion' in run.stderr
            print(label,run.stderr.split('assertion ',1)[1].split('note:')[0].strip())
