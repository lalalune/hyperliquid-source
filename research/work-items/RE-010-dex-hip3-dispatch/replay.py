"""RE-010 #3920. MainOrHip3 reader control flow, node #115."""
import capstone
import io
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT/'research/work-items'
HARNESS = ITEMS/'RE-007-node115-dex-registry-identity-batch-10/harness'
HIGH = runpy.run_path(str(ITEMS/'RE-010-dex-hip3-visitor/census.py'))


def build(tmp):
    vendor = ROOT/'src/global-constants/vendor/serde_json-1.0.152'
    probe = tmp/'harness'
    shutil.copytree(HARNESS,probe)
    for path in ('Cargo.lock','Cargo.toml','l/Cargo.toml'):
        f = probe/path
        f.write_text(f.read_text(encoding="utf-8").replace('node-runtime/vendor/serde_json','global-constants/vendor/serde_json')
                     .replace('1.0.154','1.0.152'), encoding="utf-8")
    dex = probe/'l/src/dex.rs'
    src = dex.read_text(encoding="utf-8")
    keep = '    std::hint::black_box(core::ptr::drop_in_place::<serde_json::Error> as unsafe fn(*mut serde_json::Error));'
    require(src.count('    run_json(b);')==1,'consumer')
    dex.write_text(src.replace('    run_json(b);','    run_json(b);\n'+keep), encoding="utf-8")
    flags = ['-C','save-temps','-C','symbol-mangling-version=v0','-C','llvm-args=-import-instr-limit=70',
             f'--remap-path-prefix={vendor}=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json']
    env = dict(os.environ,CARGO_NET_OFFLINE='true',CARGO_TARGET_DIR=str(tmp),
               CARGO_ENCODED_RUSTFLAGS='\x1f'.join(flags))
    subprocess.run(['cargo','+1.95.0','build','--config',
                    'profile.release.package.alt_state_decode.codegen-units=24',
                    '--release','--offline','--locked','-j5'],cwd=probe,env=env,check=True)


sys.path.insert(0,str(ITEMS/'RE-010-dex-cap-tree'))
from tree import ELFFile,bp,read,digest,require,eh_frame_records

JSON,LOW,HIGH_VA = 0x1e14ba0,0x1c31270,0x4ae7bd0
BASES = {JSON:0x5cfb44, LOW:0x5be2d8, HIGH_VA:0x8ae3e8}


def sites(data):
    """Bounded parser for the observed gcc_except_table call-site encoding."""
    pos = 2
    def leb():
        nonlocal pos
        n = 0
        for shift in range(0,35,7):
            b = data[pos]
            pos += 1
            n |= (b&127)<<shift
            if b<128:
                return n
        raise ValueError('uleb')
    require(data[0]==255 and data[1] in (155,255),'header')
    if data[1]==155:
        leb()
    require(data[pos]==1,'call encoding')
    pos += 1
    size = leb()
    stop = pos+size
    out = []
    while pos<stop:
        out.append((leb(),leb(),leb(),leb()))
    require(pos==stop,'call-site extent')
    return out


def decode(data):
    c = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    inst = {i.address:i for i in c.disasm(data,0)}
    require(sum(i.size for i in inst.values())==len(data),'decode')
    return inst


def align(source,target,fields,seeds,src_eh,dst_eh):
    left,right = decode(source),decode(target)
    todo = [(0,0),*seeds]
    forward,back,links = {},{},{}
    bypass = [set(),set()]
    def follow(code,pc,side):
        traversed = set()
        while True:
            require(pc in code and pc not in traversed,('invalid edge',side,pc))
            traversed.add(pc)
            op = code[pc]
            if op.mnemonic=='jmp' and op.op_str.startswith('0x'):
                bypass[side].add(pc)
                pc = int(op.op_str,16)
            else:
                return pc
    def landing(pc,regions):
        return next(((pad,act) for i,n,pad,act in regions if i<=pc<i+n),(0,0))
    flips = []
    while todo:
        a,b = todo.pop()
        x,y = follow(left,a,0),follow(right,b,1)
        if x in forward or y in back:
            require(forward.get(x)==y and back.get(y)==x,('join',x,y,forward.get(x),back.get(y)))
            continue
        forward[x],back[y] = y,x
        u,v = left[x],right[y]
        fall = x+u.size,y+v.size
        # Queue taken and fallthrough edges separately. An opposite
        # condition must send them to the opposite successors.
        if u.mnemonic.startswith('j') and u.mnemonic!='jmp':
            jump = int(u.op_str,16),int(v.op_str,16)
            if u.mnemonic!=v.mnemonic:
                require({u.mnemonic,v.mnemonic}=={'je','jne'},'branch condition')
                flips.append((x,y))
                todo.extend([(jump[0],fall[1]),(fall[0],jump[1])])
            else:
                todo.extend([jump,fall])
            continue
        i = x+u.size-4
        if i in fields:
            require(i not in links and bytes(u.bytes[-4:])==bytes(4),'unique relocation')
            require(u.bytes[:-4]==v.bytes[:-4] and u.size==v.size and u.size>4,'field opcode')
            links[i] = y+v.size-4
        else:
            require(u.bytes==v.bytes,('opcode',hex(x),hex(y),u.mnemonic,v.mnemonic))
        if u.mnemonic=='call':
            # These two calls have no normal successor. The binding is
            # checked separately against the GOT slot or resume PLT stub.
            if i in fields and ('panic_in_cleanup' in fields[i]['symbol'] or fields[i]['symbol']=='_Unwind_Resume'):
                continue
            p,action = landing(x,src_eh)
            q,other = landing(y,dst_eh)
            require(bool(p)==bool(q) and action==other,('LSDA',hex(x),hex(y),p,q,action,other))
            if p:
                todo.append((p,q))
        if u.mnemonic not in ('ret','ud2','int3','jmp') and fall[0]<len(source):
            todo.append(fall)
    for code,used,skip in [(left,forward,bypass[0]),(right,back,bypass[1])]:
        rest = set(code)-used.keys()-skip
        require(all(code[i].mnemonic=='nop' for i in rest),('unpaired',sorted(rest)[:18]))
    require(set(links)==set(fields),'field coverage')
    return forward,links,flips,[sorted(x) for x in bypass]


def analyze(elf,frame,obj,sym):
    a = frame['start']
    section = obj.get_section(sym['st_shndx'])
    src = section.data()
    tgt = read(elf,a,frame['end']-a,'.text')
    require(sym['st_value']==0 and len(src)==sym['st_size']==len(tgt),'whole function')
    require('StrRead' in sym.name if a==JSON else 'rmp_serde' in sym.name,'reader')
    rel = list(HIGH['fields'](obj,section))
    fields = {r['offset']:r for r,_ in rel}
    raw = bp.compare(src,tgt,list(fields.values()))
    print(hex(a),len(src),'raw',raw['raw_equal_bytes'],'outside differences',len(raw['non_relocation_difference_offsets']))
    require(not raw['relocation_qualified'] and len(fields)==175,'negative control')
    tables = [(r['addend']+4,t) for r,t in rel if t and t.name.startswith('.rodata._')]
    starts = sorted(b for b,t in tables)
    table = tables[0][1]
    require(all(t.name==table.name for b,t in tables) and starts[0]==0,'table group')
    data = read(elf,BASES[a],table.data_size,'.rodata')
    seeds = []
    for r,t in HIGH['fields'](obj,table):
        i = r['offset']
        require(i==4*len(seeds) and r['kind']==2 and t.name==section.name,'table ref')
        k = max(v for v in starts if v<=i)
        seeds.append((r['addend']-i+k,BASES[a]+k+struct.unpack_from('<i',data,i)[0]-a))
    require(len(seeds)*4==len(data),'table extent')
    lsda = obj.get_section_by_name('.gcc_except_table.'+sym.name).data()
    src_eh = sites(lsda)
    dst_eh = sites(read(elf,frame['lsda'],len(lsda)+16,'.gcc_except_table'))
    forward,links,flips,bypass = align(src,tgt,fields,seeds,src_eh,dst_eh)
    print('paired',len(forward),'inverted',flips,'direct jumps',list(map(len,bypass)))


    incoming = {JSON:(0x2bc2ec0,387),LOW:(0x17b9270,268),HIGH_VA:(0x4790bd0,268)}
    caller,offset = incoming[a]
    call = read(elf,caller+offset-1,5,'.text')
    require(call[0]==0xe8 and caller+offset+4+struct.unpack_from('<i',call,1)[0]==a,'caller')
    require(len(seeds)==(29 if a==JSON else 504) and len(src_eh)==len(dst_eh)==(74 if a==JSON else 57),
            'switch or LSDA cardinality')
    require(flips==([] if a==JSON else [(1218,1159)]),'branch inversion')
    refs = []
    for r,t in rel:
        i = r['offset']
        j = links[i]
        require(src[i:i+4]==bytes(4) and r['kind'] in (2,4,9),'RELA')
        base = a+j+struct.unpack_from('<i',tgt,j)[0]-r['addend']
        if t and t.name==table.name:
            require(base==BASES[a],'switch placement')
        elif 'panic_in_cleanup' in r['symbol']:
            require(base==0x64df4c0 and r['kind']==9 and r['addend']==-4,'cleanup panic')
        elif r['symbol']=='_Unwind_Resume':
            require(base==0x63f0a50 and r['kind']==4 and r['addend']==-4,'resume')
        elif a!=JSON and i==5309:
            require('visit_seq' in r['symbol'] and base==(0x1865570 if a==LOW else 0x48398b0),'visitor')
        refs.append(dict(**r,target_offset=j,target_base=base))
    print('switch entries',len(seeds),'LSDA ranges',len(dst_eh),'distinct landing pads',
          len({pad for _,_,pad,_ in dst_eh if pad}),'linked fields',len(refs))
    # Controls for changes which a position-insensitive inventory would miss.
    def rejects(code,entries,regions):
        try:
            align(src,code,fields,entries,src_eh,regions)
        except ValueError:
            return
        raise ValueError('mutation survived')
    rejects(HIGH['flipped'](tgt,0),seeds,dst_eh)
    rejects(tgt,[(seeds[0][0],len(tgt)),*seeds[1:]],dst_eh)
    rejects(tgt,seeds,[(lo,n,0,act) for lo,n,pad,act in dst_eh])
    require(len(forward)==(1350 if a==JSON else 2078),'paired count')
    require(len(raw['non_relocation_difference_offsets'])=={JSON:576,LOW:1893,HIGH_VA:1892}[a],'raw differences')
    return dict(frame=frame,symbol=sym.name,source_sha256=digest(src),target_sha256=digest(tgt),
                comparison=raw,field_pairs=refs,paired_instructions=sorted(forward.items()),
                jumps=bypass,inverted=flips,table_base=BASES[a],table_starts=starts,entries=seeds,
                source_ranges=src_eh,target_ranges=dst_eh,incoming=incoming[a])


def collect(tmp):
    node = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(node)==HIGH['SHA'],'node')
    print('node #115',HIGH['SHA'])
    elf = ELFFile(io.BytesIO(node))
    frames = {r['start']:r for r in eh_frame_records(node)[1]}
    records = {}
    for p in sorted((tmp/'release/deps').glob('alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o')):
        obj = ELFFile(io.BytesIO(p.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type']!='STT_FUNC' or 'MainOrHip3' not in sym.name:
                continue
            for a in BASES:
                if sym['st_size']==frames[a]['end']-a:
                    require(a not in records and 'visit_enum' in sym.name,'symbol selection')
                    records[a] = analyze(elf,frames[a],obj,sym)
    require(set(records)==set(BASES),'roots')
    lo,hi = records[LOW],records[HIGH_VA]
    require(lo['source_sha256']==hi['source_sha256'] and lo['paired_instructions']==hi['paired_instructions'],
            'shared MessagePack body')
    diffs = [l['offset'] for l,h in zip(lo['field_pairs'],hi['field_pairs'])
             if l['target_base']!=h['target_base']]
    require(len(diffs)==131,'different MessagePack bindings')
    print('MessagePack references with different destinations',len(diffs))
    print('PASS diagnostic flow only, three negative byte results, opcode, switch and LSDA controls')
    data = json.dumps(dict(target_sha256=HIGH['SHA'],records=records),sort_keys=True,separators=(',',':'))
    ids = {}
    def module(match):
        return '.llvm.module'+str(ids.setdefault(match[0],len(ids)))
    return re.sub(r'\.llvm\.[0-9]+',module,data)+'\n'
