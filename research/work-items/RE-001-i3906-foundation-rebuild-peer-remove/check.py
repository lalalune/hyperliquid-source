"""MIT. Place real compiler operands; compare complete functions and unwind data."""
import hashlib, json, runpy, struct, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
C=runpy.run_path(str(HERE.parent/'RE-001-i3906-foundation-rebuild-removal-iterator/compare.py'))
V=runpy.run_path(str(HERE.parent/'RE-001-node115-l1map-scalar-removal/verify.py'))
D=runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-map-removal/verify.py'))
sha=lambda b:hashlib.sha256(b).hexdigest()
STARTS={'parent':0x4ddda90,'tree':0x51d6f00,'search':0x57f47c0,'collect':0x5ba66c0,'iterator':0x51db960,'wrap':0x580cf10}
TREE_DEST={176:0x4d35630,246:0x64df4a0,273:0x64a36d0,279:0x64df830,286:0x913418,293:0x649a528,304:0x64df730}

def check(directory):
    for path,digest in json.loads((HERE/'provenance.json').read_text(encoding="utf-8"))['inputs'].items():
        assert sha((ROOT/path).read_bytes())==digest,path
    im=C['load_image'](); rows=C['extract'](directory); objects={}
    for path in sorted(directory.glob('rmprobe.rmprobe.*rcgu.o')):
        obj=C['B'](path.read_bytes())
        for s in obj.functions: objects[s]=obj
    all_objects=list({id(b):b for b in objects.values()}.values())
    relative=im.relative(); symbols={v['symbol']:k for k,v in rows.items()}
    controls={'nonfield_bytes':0,'operand_bytes':0,'wrong_destinations':0,'extents':0,'interior_entries':0}
    output={}
    for role in ('parent','tree','search','wrap'):
        row=rows[role];a=STARTS[role];b=objects[row['symbol']]
        sec,=[sec for name,sec,off in b.symbols if name==row['symbol'] and off==0]
        source=bytes.fromhex(row['code']);assert b.data[sec]==source
        assert im.exact_fde(a)==(a,a+len(source))
        target=im.blob[im.offset(a):im.offset(a)+len(source)]
        before=C['compare'](source,row['relocations'],target);assert before['result']=='match'
        linked=bytearray(source);bindings=[];fields=set()
        for p,k,add,(name,ds,dv) in b.operands(sec):
            assert k in (2,4,9) and add==-4
            name=name.removeprefix('.text.');data=None
            if role=='parent':
                assert k==4
                if name=='_Unwind_Resume':
                    dest=0x63f0a50
                    assert D['shared']['bucket']['plt_import'](im,dest)==name
                else:
                    child=symbols[name];dest=STARTS[child]
                    cr=rows[child];cc=bytes.fromhex(cr['code']);ca,cz=im.exact_fde(dest)
                    assert cz-ca==len(cc)
                    assert C['compare'](cc,cr['relocations'],im.blob[im.offset(ca):im.offset(ca)+len(cc)])['result']=='match'
            elif role=='wrap':
                assert k==9 and name=='memmove';dest=0x64df568
                assert D['imports'](im)[dest]=='memmove'
            else:
                assert role=='tree';dest=TREE_DEST[p]
                if k==4:
                    assert '18remove_kv_tracking' in name
                    cb=objects[name];cc,cf=cb.functions[name];ca,cz=im.exact_fde(dest)
                    assert cz-ca==len(cc)
                    assert C['compare'](cc,cf,im.blob[im.offset(ca):im.offset(ca)+len(cc)])['result']=='match'
                    data={'child_bytes':len(cc),'child_source_sha256':sha(cc),'status':'relocation-qualified only'}
                elif k==9:
                    key,endpoint={246:('_rjem_sdallocx',0x635de30),279:('13unwrap_failed',0x1680c10),304:('5panic',23596640)}[p]
                    assert name.endswith(key) and relative[dest]==endpoint
                    data={'endpoint':hex(endpoint)}
                else:
                    db=b
                    if not ds:
                        db,ds,dv=next((ob,ss,v) for ob in all_objects for nn,ss,v in ob.symbols if nn==name and ss)
                    if p==286:
                        literal=db.data[ds][dv:dv+33]
                        assert len(literal)==33 and literal==im.blob[im.offset(dest):im.offset(dest)+33]
                        data={'literal_hex':literal.hex()}
                    else:
                        raw=db.data[ds][dv:dv+24];n,line,col=struct.unpack_from('<QII',raw,8)
                        rel,=[r for r in db.operands(ds) if r[0]==dv]
                        _,kind,ad,(_,ps,pv)=rel;assert kind==1
                        path=db.data[ps][pv+ad:pv+ad+n].decode()
                        assert '/library/' in path
                        location=('library/'+path.split('/library/')[1],line,col)
                        assert im.location(dest,relative)==location
                        data={'location':list(location)}
            struct.pack_into('<i',linked,p,dest+add-(a+p))
            bindings.append({'offset':p,'kind':k,'addend':add,'role':symbols.get(name,name.split('17h')[0]),'destination':hex(dest),'data':data})
            fields.update(range(p,p+4))
            wrong=bytearray(linked);struct.pack_into('<i',wrong,p,dest+16+add-(a+p))
            assert wrong[p:p+4]!=target[p:p+4];controls['wrong_destinations']+=1
        assert bytes(linked)==target
        for i in range(len(target)):
            bad=bytearray(target);bad[i]^=1;assert bad!=linked
            masked=C['compare'](source,row['relocations'],bad)['result']=='match'
            assert masked==(i in fields)
            controls['operand_bytes' if masked else 'nonfield_bytes']+=1
        for bad in (target[:-1],target+b'\0'):
            assert C['compare'](source,row['relocations'],bad)['result']=='extent-mismatch'
            controls['extents']+=1
        try:im.exact_fde(a+1)
        except Exception:controls['interior_entries']+=1
        else:raise AssertionError('interior accepted')
        cs=Cs(CS_ARCH_X86,CS_MODE_64);cs.detail=True
        ins=list(cs.disasm(target,a));assert sum(i.size for i in ins)==len(target)
        bounds={i.address for i in ins};branches=[]
        for i in ins:
            if i.group(CS_GRP_JUMP):
                if i.operands[0].type!=2:
                    assert role=='wrap' and i.mnemonic=='jmp'
                    if i.operands[0].type==3:
                        assert i.address+i.size+i.operands[0].mem.disp==0x64df568
                    else:
                        assert i.address==0x580d181 and i.op_str=='rax'
                        assert target[0x260:0x263]==bytes.fromhex('4c89e8')
                    continue
                assert i.operands[0].imm in bounds
                branches.append([i.address-a,i.mnemonic,i.operands[0].imm-a])
        output[role]={'start':hex(a),'end':hex(a+len(target)),'file_offset':im.offset(a),'source_hex':source.hex(),
                      'target_hex':target.hex(),'source_sha256':sha(source),'target_sha256':sha(target),'raw_equal_before':before['raw_equal_bytes'],
                      'raw_differences':before['raw_difference_offsets'],'placed_equal':len(target),'bindings':bindings,'branches':branches}
    # Compare this build's entire parent FDE/CIE/LSDA using the existing encoding checker.
    row=rows['parent'];b=objects[row['symbol']];sec='.text.'+row['symbol'];lsda='.gcc_except_table.'+row['symbol']
    assert not list(b.operands(lsda))
    row.update(V['U']['compiler_frame'](b,sec,lsda,613));row['lsda']=b.data[lsda].hex()
    eh,base=V['U']['section'](im,'.eh_frame');cies,frames=V['U']['walk_eh_frame'](eh,base)
    frame,=[f for f in frames if f['entry']==STARTS['parent']]
    unwind=V['unwind'](im,row,frame,cies[frame['cie_record_offset']],base,V['U']['personality_slot'](im))
    controls['unwind_corruptions']=0
    for field in ('fde','cie','lsda'):
        bad=dict(row);raw=bytearray.fromhex(row[field]);raw[-1]^=1;bad[field]=raw.hex()
        try:V['unwind'](im,bad,frame,cies[frame['cie_record_offset']],base,V['U']['personality_slot'](im))
        except (AssertionError,ValueError):controls['unwind_corruptions']+=1
        else:raise AssertionError('corrupt '+field+' accepted')
    unwind['compiler_hex']={f:row[f] for f in ('fde','cie','lsda')}
    return {'target_sha256':C['SHA256'],'rows':output,'controls':controls,'unwind':unwind,'callers':V['callers'](im)}

if __name__=='__main__':
    result=check(Path(sys.argv[1]));data=json.dumps(result,indent=2,sort_keys=True)+'\n'
    if len(sys.argv)>2:
        dest=Path(sys.argv[2]);assert dest.resolve().is_relative_to(ROOT/'work');dest.write_text(data, encoding="utf-8")
    else:assert result==json.loads((HERE/'observations.json').read_text(encoding="utf-8"))
    print('PASS: parent/tree/search/wrap placed bytes',sum(r['placed_equal'] for r in result['rows'].values()))
    print(json.dumps(result['controls'],sort_keys=True))
    print('PASS: same-build direct children, parent FDE/CIE/LSDA and prior callers')
