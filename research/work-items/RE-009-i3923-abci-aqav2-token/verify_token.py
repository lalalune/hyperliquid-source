"""Compare the eight-field checkpoint record with node #115. ELF VAs only."""
import json
from elftools.elf.elffile import ELFFile
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
sys.path.insert(0,str(ITEMS/'RE-009-i3923-abci-aqav2-map-fields'))
from verify_maps import Target, SHA, functions, inspect, sha, operands, require, compare, placed_frame

VA = 0x3c466b0
N = 693
PATH = [(0x422ed40,0x422ee82,0x3c13960),(0x3c13960,0x3c13f61,0x3d35d60),
        (0x3d35d60,0x3d35e76,0x415fbd0),(0x415fbd0,0x415ff52,VA)]
TEXT = 0x41c6110
HEX = 0x64e4d08
FIXED = 0x3d40000
DEST = [0x3d4f6d0,0x3d50270,0x7b9b61,TEXT,HEX,TEXT,0x7b9b64,TEXT,HEX,TEXT,
        0x7b9b67,TEXT,FIXED,0x7b9b6a,TEXT,FIXED,0x7b9b6d,TEXT,0x4199640,
        0x3d35250,0x7b9b71,0x3d35040,0x3d30c60]
ROLES = {0x3d4f6d0:'write_map_len',0x3d50270:'write_array_len',TEXT:'write_str',
         HEX:'to_hex_raw',FIXED:'app..Fixed',0x4199640:'serialize_bool',
         0x3d35250:'serialize_field',0x3d35040:'serialize_field',0x3d30c60:'serialize_field'}
KEYS = ['tes','trs','tea','erc','ie','ts']


def extract(root,mode):
    paths = sorted((root/mode).glob('app-*.rcgu.o'))
    (sym,code,refs), = [x for x in functions(paths,'app..Token$GT$9serialize')
                        if any('write_map_len' in s for r,s in x[2])]
    data,pair = inspect(paths,sym,{s for r,s in refs if r['kind']==2})
    keys = [data[s].decode() for r,s in refs if r['kind']==2]
    slots = [r for r,s in refs]
    source = sha((root/mode/'main.rs').read_bytes())
    helpers = {}
    if mode=='base':
        names = {}
        for (r,name),addr in zip(refs,DEST,strict=True):
            kind = 9 if addr==HEX else 4 if addr in ROLES else 2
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


def fixed_reference(t):
    p = ITEMS/'RE-011-evm-fixed-rmp-3d40650'
    doc = json.loads((p/'census.json').read_text())
    row, = [r for r in doc['records'] if r['start']==FIXED]
    off = row['source_offset']
    code = (p/'bodies.bin').read_bytes()[off:off+row['length']]
    b = t.body(FIXED)
    result = compare(code,b,row['relocations'])
    require(doc['target_sha256']==SHA and sha(code)==row['source_body_sha256']
            and b.hex()==row['target_hex'] and result['relocation_qualified'],'fixed reference')
    require([d for i,d in edges(t,FIXED,b).values()]==
            [0x64dfa60,0x455d40,0x4199e30,0x64dfa68,0x47358a0,TEXT],'fixed operands')
    require(t.read(0x455d40,16)==b'0123456789abcdef','hex digits')
    print('separate fixed reference',len(code),result['equal_non_relocation_bytes'])
    return sha(code)


def fixed_build(t, root, mode):
    paths = sorted((root/mode).glob('app-*.rcgu.o'))
    (_,_,refs), = [x for x in functions(paths,'app..Token$GT$9serialize')
                   if any('write_map_len' in s for r,s in x[2])]
    name, = {s for r,s in refs if 'app..Fixed' in s}
    (sym,body,rels), = functions(paths,name.removeprefix('.text.').split('.llvm.')[0])
    fields = [r for r,s in rels]
    if mode == 'tail':
        require(len(body)==791 and body[fields[2]['offset']-1]==0xe9,'tail jump')
        return dict(body=body.hex(),relocations=fields)
    roles = ['cache5CACHE','anon.','app6binary','detect_and_initialize','encode_ssse3','write_str']
    require(all(role in name for role,(_,name) in zip(roles,rels,strict=True)), 'fixed roles')
    require([r['kind'] for r in fields]==[9,2,4,9,4,4] and
            all(r['width']==4 and r['addend']==-4 and body[r['offset']:r['offset']+4]==bytes(4)
                for r in fields),'fixed RELA')
    literal = rels[1][1]
    _, pair = inspect(paths,sym,set())
    digits = []
    for path in paths:
        if literal.encode() not in path.read_bytes():
            continue
        with path.open('rb') as f:
            obj = ELFFile(f)
            for entry in obj.get_section_by_name('.symtab').get_symbol_by_name(literal) or []:
                if isinstance(entry['st_shndx'],int):
                    data = obj.get_section(entry['st_shndx']).data()
                    off = entry['st_value']
                    digits.append(data[off:off+entry['st_size']])
    require(digits==[t.read(0x455d40,16)],'fixed digits')
    require(list(edges(t,FIXED,t.body(FIXED)))==[r['offset'] for r in fields],'fixed offsets')
    name = rels[2][1].removeprefix('.text.').split('.llvm.')[0]
    (_,inner,rows), = functions(paths,name)
    require(len(inner)!=len(t.body(0x4199e30)) and any('write_bin' in s for r,s in rows),'binary gap')
    return dict(unwind=placed_frame(t,FIXED,pair),binary=inner.hex(),
                binary_relocations=[r for r,s in rows],binary_target_size=len(t.body(0x4199e30)))


def main(a,b):
    require(a.resolve()!=b.resolve(),'independent builds')
    print('RE-009 #3923 node #115',SHA)
    t = Target()
    for start,site,dest in PATH:
        require(any(i.address==site and i.mnemonic=='call' and d==dest
                    for i,d in edges(t,start,t.body(start)).values()),'writer edge')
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
    require(hits==[0x2928d10,VA,0x5a2b210],'twins')
    twins = {hex(s):[d for i,d in edges(t,s,t.body(s)).values()] for s in hits}
    require([s for s in hits if twins[hex(s)]==DEST]==[VA],'bindings')
    print(hex(VA),hex(VA+N),'raw',result['raw_equal_bytes'],'fixed',result['equal_non_relocation_bytes'],
          'hits',list(map(hex,hits)),'CIE/FDE',*map(len,pair))
    print('object',sha(code),'native',sha(target))
    ext = edges(t,VA,target)
    require(list(ext)==[r['offset'] for r in slots] and t.relative[HEX]==0x2eabb50,'operands')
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
        dest = t.relative[addr] if addr==HEX else addr
        native = t.body(dest)
        cmp = compare(body,native,rel) if len(body)==len(native) else None
        print(ROLES[addr],hex(dest),len(body),len(native),cmp and cmp['relocation_qualified'])
        require(cmp and cmp['relocation_qualified'],'helper')
        if addr in (0x3d35250,0x3d30c60):
            ((_,literal),(_,text),(_,seq)) = edges(t,addr,native).values()
            key,expected = (b'wo',0x416c190) if addr==0x3d35250 else (b'h',0x418c390)
            require(text==TEXT and seq==expected and t.read(literal,len(key))==key,'map binding')
        support.append(dict(address=dest,role=ROLES[addr],code=body.hex(),relocations=rel,
                            native_length=len(native),target_sha256=sha(native),comparison=cmp))
    ref = fixed_reference(t)
    require(sha(helpers[FIXED][0])==ref,'independent fixed reference bytes')
    fixed = fixed_build(t,a,'base')
    require(fixed==fixed_build(t,b,'base'),'fixed helper drift')
    print('inner binary',len(bytes.fromhex(fixed['binary'])),fixed['binary_target_size'])
    controls = {}
    for mode in ('key','size','tail'):
        x,y = [extract(root,mode) for root in (a,b)]
        require(x[:-1]==y[:-1],'control drift')
        if mode=='key':
            require(x[:2]==first[:2] and x[2]==['set']+KEYS[1:],'key-only control')
        elif mode=='tail':
            require(x[:3]==first[:3],'tail changed caller')
            tail = fixed_build(t,a,mode)
            require(tail==fixed_build(t,b,mode),'tail drift')
            controls['fixed_tail'] = tail
            print('fixed tail jump',len(bytes.fromhex(tail['body'])))
        else:
            require(len(x[0])!=N,'same encoding')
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
               keys=keys,destinations=twins,hex_slot=HEX,hex_function=t.relative[HEX],helpers=support,
               fixed_build=fixed,fixed_reference_sha256=ref)
    doc = dict(node115=SHA,path=PATH,records=[row],controls=controls)
    for name,data in [('census.json',(json.dumps(doc,indent=2, sort_keys=True)+'\n').encode()),('bodies.bin',code)]:
        if sys.argv[3:]==['--save']:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes()==data,name)


if __name__=='__main__':
    main(Path(sys.argv[1]),Path(sys.argv[2]))
