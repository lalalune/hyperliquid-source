"""Compare the seven-field msc checkpoint writer with node #115. ELF VAs only."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
sys.path.insert(0,str(ITEMS/'RE-009-i3923-abci-aqav2-map-fields'))
from verify_maps import Target, SHA, functions, inspect, sha, operands, require, compare, placed_frame

VA = 0x3d30050
N = 1030
PATH = [(0x422ed40,0x422ee82,0x3c13960),(0x3c13960,0x3c1493a,VA)]
TEXT = 0x41c6110
F64 = 0x4199450
UINT = 0x3d517e0
DEST = [0x7b9f57,TEXT,0x3d4f6d0,0x3d50270,0x7b9d31,TEXT,F64,
        0x7b9d34,TEXT,0x3d52310,0x7b9d37,TEXT,0x3d52310,
        0x7b9d3a,TEXT,UINT,0x7b9d3d,TEXT,UINT,0x3d33220,0x45a1c4,0x3d34470,
        0x43bd550,0x43bd550,0x43bd910,0x43bd910]
ROLES = {TEXT:'write_str',0x3d4f6d0:'write_map_len',0x3d50270:'write_array_len',
         F64:'duration',0x3d52310:'Marker5to_u8',UINT:'write_uint',
         0x3d33220:'serialize_field',0x3d34470:'serialize_field',
         0x43bd550:'finish_grow',0x43bd910:'do_reserve_and_handle'}
KEYS = ['msc','apw','ape','tse','mts','nts','scri']


def extract(root,mode):
    paths = sorted((root/mode).glob('app-*.rcgu.o'))
    (sym,code,refs), = [x for x in functions(paths,'serialize_field')
                        if any('app8duration' in s for r,s in x[2])]
    data,pair = inspect(paths,sym,{s for r,s in refs if r['kind']==2})
    keys = [data[s].decode() for r,s in refs if r['kind']==2]
    slots = [r for r,s in refs]
    source = sha((root/mode/'main.rs').read_bytes())
    helpers = {}
    if mode=='base':
        names = {}
        for (r,name),addr in zip(refs,DEST,strict=True):
            kind = 4 if addr in ROLES else 2
            off = r['offset']
            require((r['kind'],r['width'],r['addend'],code[off:off+4])==(kind,4,-4,bytes(4)),'RELA')
            require(names.setdefault(addr,name)==name,'symbol drift')
            if kind==2 or addr in helpers:
                continue
            require(ROLES[addr] in name,name)
            (_,b,rows), = functions(paths,name.removeprefix('.text.').split('.llvm.')[0])
            helpers[addr] = (b,[f for f,s in rows])
        require(len(set(names.values()))==len(names),'aliased symbols')
    return code,slots,keys,source,helpers,pair


def edges(t,start,body):
    return operands(t.disassemble(start,body),start,start+len(body))


def value_checks(t):
    packet = ITEMS/'RE-007-risk-borrowed-f64'
    doc = json.loads((packet/'records.json').read_text())
    row, = [r for r in doc['records'] if r['start']==F64]
    off = row['source_offset']
    code = (packet/'bodies.bin').read_bytes()[off:off+row['body_length']]
    require(doc['target_sha256']==SHA and sha(code)==row['source_body_sha256'] and
            compare(code,t.body(F64),row['relocations'])['relocation_qualified'],'separate f64')
    require([d for i,d in edges(t,UINT,t.body(UINT)).values()]==
            [0x3d51d10,0x3d51f40,0x3d520d0,0x43bd550,0x43bd550,0x43bd910,0x43bd910,0x43bd910],
            'integer widths')
    ins = {i.address:(i.mnemonic,i.op_str) for i in t.disassemble(UINT,t.body(UINT))}
    for pc,op in [(0x3d517f0,('cmp','rdx, 0x100')),(0x3d51810,('test','dl, dl')),
                  (0x3d5185e,('shr','rax, 0x20'))]:
        require(ins[pc]==op,'integer split')
    require([d for i,d in edges(t,0x3d33220,t.body(0x3d33220)).values()]==
            [0x7b9d40,TEXT,0x418db90] and t.read(0x7b9d40,3)==b'uts','uts field')
    require([d for i,d in edges(t,0x3d34470,t.body(0x3d34470)).values()]==
            [TEXT,0x3d52310,0x43bd550,0x43bd910],'scri field')
    return sha(code)


def main(a,b):
    require(a.resolve()!=b.resolve(),'independent builds')
    print('RE-009 #3923 node #115',SHA)
    t = Target()
    for start,site,dest in PATH:
        require(any(i.address==site and i.mnemonic=='call' and d==dest
                    for i,d in edges(t,start,t.body(start)).values()),'writer edge')
    caller = 0x3c13960
    require(any(i.address==0x3c1492b and i.mnemonic=='lea' and i.op_str=='rdx, [r15 + 0xa38]'
                for i in t.disassemble(caller,t.body(caller))),'record offset')
    target = t.body(VA)
    first,second = [extract(root,'base') for root in (a,b)]
    require(first[:-1]==second[:-1],'two builds')
    code,slots,keys,source,helpers,pair = first
    result = compare(code,target,slots)
    require(len(code)==N and result['relocation_qualified'] and keys==KEYS,'record')
    info = placed_frame(t,VA,pair)
    require(info==placed_frame(t,VA,second[-1]),'frame drift')
    hits = sorted(s for s,f in t.fdes.items() if f['end']-s==N and
                  compare(code,t.body(s),slots)['relocation_qualified'])
    require(hits==[VA],'unique FDE')
    require([d for i,d in edges(t,VA,target).values()]==DEST,'bindings')
    print(hex(VA),hex(VA+N),'raw',result['raw_equal_bytes'],'fixed',result['equal_non_relocation_bytes'],
          'hits',list(map(hex,hits)),'CIE/FDE',*map(len,pair))
    print('object',sha(code),'native',sha(target))
    ext = edges(t,VA,target)
    require(list(ext)==[r['offset'] for r in slots],'operands')
    lit = iter(keys)
    for off,(i,d) in ext.items():
        if d in ROLES:
            require(i.mnemonic=='call','call')
        else:
            key = next(lit).encode()
            require(i.mnemonic=='lea' and t.read(d,len(key))==key,'key')
        corrupt = bytearray(target)
        corrupt[off] ^= 1
        require(edges(t,VA,bytes(corrupt))[off][1]!=d,'operand mutation')
    support = []
    for addr,(body,rel) in helpers.items():
        native = t.body(addr)
        cmp = compare(body,native,rel) if len(body)==len(native) else None
        print(ROLES[addr],hex(addr),len(body),len(native),cmp and cmp['relocation_qualified'])
        if addr in (F64,UINT):
            require(cmp is None and (len(body),len(native))==
                    ((56,486) if addr==F64 else (788,626)),'recheck helper extent')
        else:
            require(cmp and cmp['relocation_qualified'],'helper')
        support.append(dict(address=addr,role=ROLES[addr],code=body.hex(),relocations=rel,
                            native_length=len(native),target_sha256=sha(native),comparison=cmp))
    require(set(helpers)==set(ROLES),'direct helper coverage')
    ref = value_checks(t)
    controls = {}
    for mode in ('key','type'):
        x,y = [extract(root,mode) for root in (a,b)]
        require(x[:-1]==y[:-1],'control drift')
        if mode=='key':
            require(x[:2]==first[:2] and x[2]==KEYS[:-1]+['scir'],'key-only control')
        else:
            require(len(x[0])==1029,'scri width')
        print(mode,len(x[0]),x[2])
        controls[mode] = dict(code=x[0].hex(),relocations=x[1],keys=x[2],main_sha256=x[3])
    mask = {r['offset']+j for r in slots for j in range(4)}
    for j in range(N):
        bad = bytearray(target)
        bad[j] ^= 1
        require(compare(code,bad,slots)['relocation_qualified']==(j in mask),'bit mutation')
    for bad in (target[:-1],target+b'\0'):
        try:
            compare(code,bad,slots)
        except ValueError as exc:
            require('extent' in str(exc),'unexpected exception')
        else:
            raise ValueError('extent control')
    print('rejected',N-len(mask),'fixed flips,',len(ext),'destinations and two extent changes')
    row = dict(start=VA,end=VA+N,source_offset=0,source_body_sha256=sha(code),target_body_sha256=sha(target),
               target=target.hex(),comparison=result,relocations=slots,main_sha256=source,unwind=info,
               keys=keys,destinations=DEST,helpers=support,f64_reference_sha256=ref)
    doc = dict(node115=SHA,path=PATH,records=[row],controls=controls)
    for name,data in [('census.json',(json.dumps(doc,indent=2, sort_keys=True)+'\n').encode()),('bodies.bin',code)]:
        if sys.argv[3:]==['--save']:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes()==data,name)


if __name__=='__main__':
    main(Path(sys.argv[1]),Path(sys.argv[2]))
