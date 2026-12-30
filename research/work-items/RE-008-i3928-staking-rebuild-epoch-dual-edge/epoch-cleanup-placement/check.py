"""MIT. RE-008 #3928. Test snapshot and slice references against writer edges."""
import contextlib
import io
import json
import runpy
import struct
from pathlib import Path
import capstone

prior = Path(__file__).resolve().parent.parent/'validator-row-cleanup'
with contextlib.redirect_stdout(io.StringIO()) as report:
    row = runpy.run_path(str(prior/'check.py'))
assert report.getvalue()==(prior/'offline.log').read_text(encoding="utf-8")
node,ds,sha = row['node'],row['ds'],row['f']['sha']
src = prior.parents[1]/'RE-008-alt-bridge-records'
data = (src/'bodies.bin').read_bytes()
meta = (src/'census.json').read_bytes()
assert sha(data)=='3ca6947b929a6271b276e6a69976be4f2e86196cf7ca989889e6b5e9f0051572'
assert sha(meta)=='09659b8b88ccd0c9b1b6d2f46c4c0da5aef95d19c7ba5abb3b13f56941e5dda3'
archive=json.loads(meta)
assert archive['target_sha256']==row['pair']['r']['DIGEST']
print('RE-008 #3928 #115',archive['target_sha256'],capstone.__version__)
print('row replay, archive and census',sha(report.getvalue().encode()),sha(data),sha(meta))
snapshot,span,tree=0x38f6d60,row['span'],0x3934c80
free,panic,resume=row['free'],0x64df4c0,0x63f0a50
validator=0x3909890
for slot,dest in [(free,0x635de30),(panic,0x1680cab),(0x64df830,0x1680c10)]:
    assert node.relative(slot)==dest
    print('relative',hex(slot),hex(dest))
for p,dest in [(0x3932f91,snapshot),(0x45369bb,span),(0x4536955,tree),
               (0x3932fc3,resume),(0x3934ce9,validator),(0x3934d32,validator)]:
    call=node.read(p-1,5)
    assert call[0]==232 and p+4+struct.unpack('<i',call[1:])[0]==dest
    print('caller',hex(p-1),call.hex(),hex(dest))
name=ds['callee'](ds['callee'](ds['insert'],269),145)
rust,refs=row['f']['body'](ds['objs'],name)
assert len(rust)==1261
print('writer',name,refs)
roles=['dying_next','_rjem_sdallocx','dying_next','ty..Validator','ty..Validator',
       '_rjem_sdallocx','_rjem_sdallocx','anon.','unwrap_failed','ty..Validator',
       '_rjem_sdallocx','_Unwind_Resume','panic_in_cleanup']
prediction=[validator,free,validator,span,span,free,free,0x646ebc0,0x64df830,span,free,resume,panic]
plans=[]
for (p,k,a,s),role,dest in zip(refs,roles,prediction,strict=True):
    assert role in s and a==-4
    plans.append((p if p<300 else p+16,k,dest))
assert len(set(refs[i][3] for i in [3,4,9]))==1 and refs[0][3]==refs[2][3]
slice_plan=[(190,9,free),(231,4,row['step']),(285,4,row['row']),(298,4,resume),(304,9,panic)]
frames=node.fdes()
for va,n,raw_count,plan in [(snapshot,1277,1230,plans),(span,308,290,slice_plan)]:
    w,=[x for x in archive['windows'] if x['start']==va]
    assert w['end']==va+n and 'staking::' in w['symbol']
    print(frames[va],w['symbol'])
    body=data[w['offset']:w['offset']+n]
    target=node.read(va,n)
    assert sha(body)==w['body_sha256'] and sha(target)==w['target_body_sha256']
    assert sum(a==b for a,b in zip(body,target))==w['raw_equal_bytes']==raw_count
    fields=[(r['offset'],r['type'],r['addend'],'archive') for r in w['relocations']]
    row['place'](va,(body,fields),plan)
    for p,k,dest in plan:
        if dest in (validator,row['step']):
            wrong=bytearray(target)
            other=validator if dest!=validator else row['step']
            struct.pack_into('<i',wrong,p,other-va-p-4)
            assert wrong!=target

# Compare complete instructions including relative branches, no address edits.
dis=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
def loop(va,n,start):
    instructions=list(dis.disasm(node.read(va,n),va))
    assert instructions[-1].address+instructions[-1].size==va+n
    selected=[i for i in instructions if start<=i.address-va<start+232]
    code=b''.join(i.bytes for i in selected)
    assert len(code)==232 and code==node.read(va+start,232)
    for i in selected:
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    return code
print(frames[tree])
common=loop(tree,1065,286)
assert common==loop(snapshot,1277,366) and common!=node.read(snapshot+365,232)
assert common not in rust
print('PASS 1520 raw, 1585 placed, 18 fields, shared 232-byte loop, wrong iterator and shift controls')
