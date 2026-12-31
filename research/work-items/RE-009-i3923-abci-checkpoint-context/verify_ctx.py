"""Compare the checkpoint block context with node #115. ELF VAs only."""
import json
from elftools.elf.elffile import ELFFile
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
sys.path.insert(0,str(ITEMS/'RE-009-i3923-abci-aqav2-map-fields'))
from verify_maps import Target, SHA, functions, inspect, sha, operands, require, compare, placed_frame

VA = 0x421d2c0
N = 1129
PATH = [(0x422ed40,0x422ee82,0x3c13960),(0x3c13960,0x3c13aee,VA)]
TEXT = 0x41c6110
UINT = 0x3d517e0
MAP = 0x3d4f6d0
ARRAY = 0x3d50270
DEST = [MAP,ARRAY,0x7c8177,TEXT,UINT,0x459180,TEXT,MAP,ARRAY,0x7c87dd,TEXT,UINT,
        0x7c818c,TEXT,UINT,0x7c8186,TEXT,UINT,0x459c78,TEXT,UINT,0x4199820,
        0x7c818c,TEXT,UINT,0x459e8c,0x4309920,0x7c8191,0x4309920,
        0x458e38,0x4308ab0,0x459730,0x4308ab0,0x7c819a,0x4308ab0,0x4309650,
        0x4549c0,0x43096f0,0x7c81b2,0x4308dc0]
ROLES = {TEXT:'write_str',MAP:'write_map_len',ARRAY:'write_array_len',
         UINT:'write_uint',0x4199820:'serialize_none',
         **{v:'serialize_field' for v in (0x4309920,0x4308ab0,0x4309650,0x43096f0,0x4308dc0)}}
KEYS = 'hardfork_height hardfork version round height tx_index round time prev_time next_oid next_lid next_twap_id use_system_nonce mac'.split()


def literals(paths,wanted):
    values = {}
    for path in paths:
        raw = path.read_bytes()
        if not any(name.encode() in raw for name in wanted):
            continue
        with path.open('rb') as f:
            elf = ELFFile(f)
            for z in elf.get_section_by_name('.symtab').iter_symbols():
                if not isinstance(z['st_shndx'],int):
                    continue
                sec = elf.get_section(z['st_shndx'])
                name = z.name or sec.name
                if name not in wanted:
                    continue
                off = z['st_value']
                data = sec.data()[off:off+z['st_size']] if z.name else sec.data()
                require(data and values.setdefault(name,data)==data,'ambiguous data')
    require(set(values)==wanted,'missing literal')
    return values


def extract(root,mode):
    paths = sorted(f for f in (root/mode).glob('*.rcgu.o') if f.read_bytes().startswith(b'\x7fELF'))
    (sym,code,refs), = [x for x in functions(paths,'AbciContext')
                        if 'serialize17h' in x[0]]
    _,pair = inspect(paths,sym,set())
    data = literals(paths,{s for r,s in refs if r['kind']==2})
    keys = [data[s].decode() for r,s in refs if r['kind']==2]
    slots = [r for r,s in refs]
    source = {n:sha((root/mode/n).read_bytes()) for n in ['main.rs','lib.rs']}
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
    fields = {0x4309920:[TEXT,0x459f78,0x41a0380],0x4308ab0:[TEXT,UINT],
              0x4309650:[0x7c81a6,TEXT,UINT],0x4308dc0:[TEXT,UINT],
              0x43096f0:[TEXT,0x3d52310,0x43bd550,0x43bd910]}
    for a,expected in fields.items():
        require([d for i,d in edges(t,a,t.body(a)).values()]==expected,'field destinations')
    require(t.read(0x459f78,4)==b'Time' and t.read(0x7c81a6,12)==b'system_nonce','nested keys')
    return fields


def main(a,b):
    require(a.resolve()!=b.resolve(),'independent builds')
    print('RE-009 #3923 node #115',SHA)
    t = Target()
    for start,site,dest in PATH:
        require(any(i.address==site and i.mnemonic=='call' and d==dest
                    for i,d in edges(t,start,t.body(start)).values()),'writer edge')
    caller = 0x3c13960
    require(t.read(0x7b9f2a,3)==b'ctx' and
            (0x3c13ac5,0x7b9f2a) in [(i.address,d) for i,d in edges(t,caller,t.body(caller)).values()],
            'ctx key')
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
    require(hits==[0x276a2d0,VA],'fixed hits')
    other = [d for i,d in edges(t,hits[0],t.body(hits[0])).values()]
    require(other!=DEST,'twin destinations')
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
        if addr in (MAP,ARRAY,TEXT,UINT,0x4309920,0x43096f0):
            require(cmp is None,'recheck helper extent')
        else:
            require(cmp and cmp['relocation_qualified'],'helper')
        support.append(dict(address=addr,role=ROLES[addr],code=body.hex(),relocations=rel,
                            native_length=len(native),target_sha256=sha(native),comparison=cmp))
    require(set(helpers)==set(ROLES),'direct helper coverage')
    ref = value_checks(t)
    controls = {}
    for mode in ('key','swap'):
        x,y = [extract(root,mode) for root in (a,b)]
        require(x[:-1]==y[:-1],'control drift')
        if mode=='key':
            require(x[:2]==first[:2] and x[2]==[k if k!='next_lid' else 'next_dil' for k in KEYS],'key-only control')
        else:
            require(len(x[0])==N and x[2]==KEYS and
                    not compare(x[0],target,x[1])['relocation_qualified'],'round swap')
        print(mode,len(x[0]),x[2])
        controls[mode] = dict(code=x[0].hex(),relocations=x[1],keys=x[2],source_files=x[3])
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
               target=target.hex(),comparison=result,relocations=slots,source_files=source,unwind=info,
               keys=keys,destinations=DEST,helpers=support,nested_edges=ref,other_destinations=other)
    doc = dict(node115=SHA,path=PATH,records=[row],controls=controls)
    for name,data in [('census.json',(json.dumps(doc,indent=2, sort_keys=True)+'\n').encode()),('bodies.bin',code)]:
        if sys.argv[3:]==['--save']:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes()==data,name)


if __name__=='__main__':
    main(Path(sys.argv[1]),Path(sys.argv[2]))
