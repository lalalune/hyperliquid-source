#!/usr/bin/env python3
# Independently authored static evidence checker; MIT.
import hashlib, io, json
from pathlib import Path
import capstone
from capstone import x86 as X
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p/'artifacts/node/115/hl-node').is_file())
inputs = json.loads((HERE/'inputs.json').read_text())
data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(data).hexdigest() == inputs['target_sha256']
elf = ELFFile(io.BytesIO(data))
secs = [s for s in elf.iter_sections() if s['sh_type'] != 'SHT_NOBITS' and s['sh_flags'] & 2]
def read(a,n):
    assert n > 0
    for s in secs:
        if s['sh_addr'] <= a and a+n <= s['sh_addr']+s['sh_size']:
            o=s['sh_offset']+a-s['sh_addr']
            b=data[o:o+n]
            assert len(b)==n
            return b
    raise ValueError('unmapped or crossing section')
fdes={e['initial_location']:e['address_range'] for e in elf.get_dwarf_info().EH_CFI_entries() if isinstance(e,FDE)}
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.detail=True
def decode(body,a):
    ins=list(md.disasm(body,a))
    assert sum(i.size for i in ins)==len(body)
    return ins
def sites(body,a):
    ins=decode(body,a); out=[]; masked=bytearray(body)
    for j,i in enumerate(ins):
        for op in i.operands:
            if op.type==X.X86_OP_IMM and (i.group(capstone.CS_GRP_CALL) or i.group(capstone.CS_GRP_JUMP)):
                k='code'; dst=op.imm; off=i.imm_offset; size=i.imm_size
            elif op.type==X.X86_OP_MEM and op.mem.base==X.X86_REG_RIP:
                k='literal'; dst=i.address+i.size+op.mem.disp; off=i.disp_offset; size=i.disp_size
            else: continue
            row={'offset':i.address-a,'kind':k,'destination':dst,'instruction':i.mnemonic+' '+i.op_str}
            if k=='literal':
                assert i.mnemonic=='lea' and i.reg_name(i.operands[0].reg)=='rsi'
                nxt=ins[j+1]
                assert nxt.mnemonic=='mov' and nxt.operands[0].reg==X.X86_REG_EDX and nxt.operands[1].type==X.X86_OP_IMM
                row['length']=nxt.operands[1].imm
            out.append(row)
            # Keep short branch operands: these are identical local edges.
            if size==4:
                start=i.address-a+off; masked[start:start+size]=bytes(size)
    return out,bytes(masked)
records=sorted(inputs['records'],key=lambda r:r['start'],reverse=True)
a,b=[r['start'] for r in records]; n=522
bodies=[]
for r in records:
    assert fdes[r['start']]==r['end']-r['start']==n
    raw=read(r['start'],n)
    assert hashlib.sha256(raw).hexdigest()==r['target_body_sha256']
    bodies.append(raw)
sa,ma=sites(bodies[0],a); sb,mb=sites(bodies[1],b)
assert ma==mb
assert [(x['offset'],x['kind']) for x in sa]==[(x['offset'],x['kind']) for x in sb]
rows=[]
for x,y in zip(sa,sb):
    da,db=x['destination'],y['destination']
    row={'offset':hex(x['offset']),'kind':x['kind'],'target':hex(da),'reference':hex(db)}
    if x['kind']=='literal':
        length=x['length']; assert length==y['length']
        p,q=read(da,length),read(db,length)
        assert p==q
        row.update(length=length,value=p.decode(),verdict='equal-complete-slice',legacy_first_difference=next((i for i,(u,v) in enumerate(zip(read(da,64),read(db,64))) if u!=v),None))
        # Last in-bounds byte corruption must fail; adjacent-byte corruption must not.
        altered=bytearray(p); altered[-1]^=1; assert bytes(altered)!=q
        extended=bytearray(p+b'!'); extended[length]^=1; assert extended[:length]==q
        assert p[:-1]!=q
    elif a<=da<a+n:
        assert da-a==db-b
        assert da in {i.address for i in decode(bodies[0],a)}
        row['verdict']='equal-local-edge'
    elif da==db:
        row['verdict']='same-destination'
    else:
        la,lb=fdes[da],fdes[db]
        ca,cb=read(da,la),read(db,lb)
        row.update(target_length=la,reference_length=lb,target_sha256=hashlib.sha256(ca).hexdigest(),reference_sha256=hashlib.sha256(cb).hexdigest(),verdict='unequal-extent' if la!=lb else 'unresolved')
        if la==lb:
            # Equal extent is insufficient: retain full-body comparison, never accept by depth.
            row['raw_equal'] = ca==cb
            aa,mm=sites(ca,da); bb,nn=sites(cb,db)
            assert mm==nn
            assert [(z['offset'],z['kind']) for z in aa]==[(z['offset'],z['kind']) for z in bb]
            nested=[]
            for u,v in zip(aa,bb):
                ua,ub=u['destination'],v['destination']
                item={'offset':hex(u['offset']),'kind':u['kind'],'target':hex(ua),'reference':hex(ub)}
                if u['kind']=='literal':
                    ln=u['length']; assert ln==v['length']
                    val=read(ua,ln); assert val==read(ub,ln)
                    corrupt=bytearray(val); corrupt[-1]^=1; assert corrupt!=read(ub,ln)
                    item.update(length=ln,value=val.decode(),verdict='equal-complete-slice')
                elif da<=ua<da+la:
                    assert ua-da==ub-db
                    assert ua in {z.address for z in decode(ca,da)}
                    item['verdict']='equal-local-edge'
                else:
                    assert fdes[ua]!=fdes[ub]
                    item.update(target_length=fdes[ua],reference_length=fdes[ub],verdict='unequal-extent')
                nested.append(item)
            row['verdict']='masked-equal-child-with-unequal-callees'
            row['destinations']=nested
    rows.append(row)
# Full decoding, no indirect transfers, no dynamic relocations over either body.
for raw,start in zip(bodies,[a,b]):
    for i in decode(raw,start):
        if i.group(capstone.CS_GRP_CALL) or i.group(capstone.CS_GRP_JUMP): assert i.operands[0].type==X.X86_OP_IMM
for s in elf.iter_sections():
    if s['sh_type'] in ('SHT_RELA','SHT_REL'):
        for r in s.iter_relocations():
            assert not any(start<=r['r_offset']<start+n for start in (a,b))
# Boundary/corruption controls do not modify target or packet inputs.
try: read(0,1)
except ValueError: pass
else: raise AssertionError('unmapped read accepted')
s=elf.get_section_by_name('.text')
try: read(s['sh_addr']+s['sh_size']-1,2)
except ValueError: pass
else: raise AssertionError('cross-section read accepted')
bad=bytearray(bodies[0]); bad[0]^=1
assert sites(bytes(bad),a)[1]!=mb
assert hashlib.sha256(bodies[0][:-1]).hexdigest()!=records[0]['target_body_sha256']
result={'target_sha256':inputs['target_sha256'],'masked_equal':True,'extent':n,'destinations':rows,'exact_copy_admissible':False,'controls':'passed'}
expected=HERE/'expected.json'
if expected.exists(): assert result==json.loads(expected.read_text())
print(json.dumps(result,indent=2, sort_keys=True))
