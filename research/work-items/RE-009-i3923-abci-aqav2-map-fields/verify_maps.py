"""Verify both map fields, their common parent, row stride and key controls."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,'research/work-items/RE-009-i3923-abci-priority-tracker-field')
from verify_pt import Target, SHA, functions, inspect, frame, sha, operands, require, compare, UNITS

PARENT = 0x3c466b0
CASES = [
    (0x3d30c60,289,0x3c468f7,'h',0x7b9b73,0x418c390,'history','history_key','x',[0x293fcb0,0x5aaeed0]),
    (0x3d35250,280,0x3c468ba,'wo',0x7b9b6f,0x416c190,'base','key','ow',[0x293e980,0x5aafd00]),
]


def field(root,mode,n,helpers=False):
    paths = sorted((root/mode).glob('app-*.rcgu.o'))
    (sym,code,refs), = [item for item in functions(paths,UNITS[0][2])
                        if len(item[1])==n and 'rmp_serde' in item[0]]
    slots = [r for r,s in refs]
    require([r['kind'] for r in slots]==[2,4,4] and all(r['width']==4 and r['addend']==-4
            and code[r['offset']:r['offset']+4]==bytes(4) for r in slots),'RELA')
    literals,unwind = inspect(paths,sym,{refs[0][1]})
    key, = literals.values()
    support = []
    for (_,name),role in zip(refs[1:],('write_str','collect_seq')):
        require(role+'17h' in name,'role')
        if helpers:
            (_,data,rel), = functions(paths,name.removeprefix('.text.').split('.llvm.')[0])
            support.append((data,[r for r,s in rel]))
    return code,slots,key.decode(),support,sha((root/mode/'main.rs').read_bytes()),unwind


def placed_frame(t,va,pair):
    cie,fde = pair
    row = t.fdes[va]
    buf = bytearray(fde)
    struct.pack_into('<Ii',buf,4,row['fde']+4-row['cie'],va-row['fde']-8)
    require(row['lsda'] is None and fde[8:12]==bytes(4) and
            frame(t.read,row['cie'])==cie and frame(t.read,row['fde'])==buf,'unwind')
    return dict(cie=cie.hex(),placed_fde=buf.hex(),row=row)


def main(a,b):
    require(a.resolve()!=b.resolve(),'independent roots')
    t = Target()
    print('RE-009 #3923 node #115',SHA)
    path = [(0x422ed40,0x422ee82,0x3c13960),(0x3c13960,0x3c13f61,0x3d35d60),
            (0x3d35d60,0x3d35e76,0x415fbd0),(0x415fbd0,0x415ff52,PARENT)]
    for start,site,dest in path:
        refs = operands(t.disassemble(start,t.body(start)),start,t.fdes[start]['end'])
        require(any(i.address==site and i.mnemonic=='call' and d==dest
                    for i,d in refs.values()),'checkpoint edge')
    owner = t.body(PARENT)
    edges = operands(t.disassemble(PARENT,owner),PARENT,PARENT+len(owner))
    calls = {i.address:d for i,d in edges.values() if i.mnemonic=='call'}
    require(t.read(0x3c468b7,3)==bytes.fromhex('4c89f2') and
            t.read(0x3c468ea,4)==bytes.fromhex('4983c620'),'map arguments')
    require(t.read(0x7b9b61,19)==b'testrsteaerciewotsh','parent literals')
    rows = []
    blob = b''
    for va,n,site,key,literal,seq,variant,control,wrong,twins in CASES:
        require(calls[site]==va,'caller')
        first,second = [field(root,variant,n,True) for root in (a,b)]
        require(first[:-1]==second[:-1],'build drift')
        code,slots,label,support,source_sha,pair = first
        require(label==key and t.read(literal,len(key))==key.encode(),'key data')
        target = t.body(va)
        result = compare(code,target,slots)
        require(result['relocation_qualified'],'field')
        hits = sorted(addr for addr,f in t.fdes.items() if f['end']-addr==n and
                      compare(code,t.body(addr),slots)['relocation_qualified'])
        require(hits==sorted([va]+twins) and set(calls.values()).intersection(hits)=={va},'twins')
        ext = operands(t.disassemble(va,target),va,va+n)
        require(list(ext)==[r['offset'] for r in slots] and
                [(i.mnemonic,d) for i,d in ext.values()]==[('lea',literal),('call',0x41c6110),('call',seq)],
                'literal and terminals')
        info = placed_frame(t,va,pair)
        require(info==placed_frame(t,va,second[-1]),'frame drift')
        print(hex(site),key,hex(va),n,'raw',result['raw_equal_bytes'],'fixed',
              result['equal_non_relocation_bytes'],'hits',list(map(hex,hits)))
        print('compiler',sha(code),'target',sha(target),'CIE/FDE',len(pair[0]),len(pair[1]))
        helpers = []
        for addr,(body,rel) in zip((0x41c6110,seq),support):
            dest = t.body(addr)
            cmp = compare(body,dest,rel) if len(body)==len(dest) else None
            print(hex(addr),len(body),len(dest),cmp and cmp['relocation_qualified'])
            helpers.append(dict(address=addr,code=body.hex(),relocations=rel,
                                target_sha256=sha(dest),native_length=len(dest),comparison=cmp))
        bad,other = [field(root,control,n) for root in (a,b)]
        require(bad[:-1]==other[:-1] and bad[:2]==first[:2] and bad[2]==wrong and
                t.read(literal,len(wrong))!=wrong.encode(),'key-only control')
        mask = {r['offset']+j for r in slots for j in range(4)}
        for j in range(n):
            corrupt = bytearray(target)
            corrupt[j] ^= 1
            require(compare(code,corrupt,slots)['relocation_qualified']==(j in mask),'bit control')
        for off in ext:
            corrupt = bytearray(target)
            corrupt[off] ^= 1
            require(operands(t.disassemble(va,bytes(corrupt)),va,va+n)[off][1]!=ext[off][1],'destination control')
        for corrupt in (target[:-1],target+b'\0'):
            try:
                compare(code,corrupt,slots)
            except ValueError as e:
                require('extent' in str(e),'length')
            else:
                raise ValueError('extent control')
        rows.append(dict(start=va,end=va+n,source_offset=len(blob),source_body_sha256=sha(code),
                         target_body_sha256=sha(target),target=target.hex(),comparison=result,
                         relocations=slots,main_sha256=source_sha,unwind=info,key=key,literal=literal,
                         caller=PARENT,call=site,hits=hits,helpers=helpers,wrong_key=wrong,
                         wrong_key_main_sha256=bad[4]))
        blob += code
    narrow,other = [field(root,'narrow',277) for root in (a,b)]
    require(narrow[:-1]==other[:-1] and narrow[2]=='wo','stride')
    print('narrow',len(narrow[0]),'wrong literals x/ow rejected, 545 fixed flips, 6 operands and 4 lengths')
    doc = dict(node115=SHA,path=path,records=rows,parent_sha256=sha(owner),narrow=dict(code=narrow[0].hex(),
               relocations=narrow[1],main_sha256=narrow[4]))
    for name,data in [('census.json',(json.dumps(doc,indent=2, sort_keys=True)+'\n').encode()),('bodies.bin',blob)]:
        if sys.argv[3:]==['--save']:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes()==data,name)


if __name__=='__main__':
    main(Path(sys.argv[1]),Path(sys.argv[2]))
