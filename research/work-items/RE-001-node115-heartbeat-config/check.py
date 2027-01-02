"""RE-001 #3929, file tracker specialization for heartbeat_jailing_config. MIT."""
import bisect
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
import csv
import gzip
import io
import json
import struct
import sys
from pathlib import Path

BASE = Path('research/work-items/RE-001-node115-latency-buckets')
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))
from buckets import (Image, SHA, TARGET, sha, ELFFile, read, dest, data, ref_name,
                     load_fdes, eh_frame_records)

T, R, J, M, V, K = 0x57d37c0, 0x50dce20, 0x52580d0, 0x4aeedc0, 0x5265790, 0x483c4a0
A, B, C, D = 0x50dd470, 0x50dd4f0, 0x50dd570, 0x50dd610
U, P, FREE = 0x63f0a50, 0x64df4c0, 0x64df4a0
W, S, Q = 0x50dd6e0, 0x5a72a20, 0x5a72c10
LAYOUT = {
    T:[0x64e0990,0x64e0008,0x64e0a10,R,0x57b97a0,0x64dfc28,0x432625,0x582a220,0x43b857,
       0x64e0b18,0x64f01d8,0x64f01c0,0x64f01d8,0x63fe250,0x63fe278,0x64df9f0,U,U,U,P],
    R:[0x64e0948,0x64e0950,0x4fcd700,0x446b15,0x582a220,0x43b857,0x64df6e8,0x4ece230,
       0x64e0938,0x91c30a,0x159fca0,0x64e09b8,A,0x64e09c0,B,FREE,J,D,FREE,M,C,FREE,FREE,U],
    J:[V,FREE,0x5259050,FREE,U],
    A:[0x4fcd700,0x64df4b0,0x43dbe3,0x5101070,0x50f0580,0x50f0580,U,P],
    B:[0x4fcd700,0x64df4b0,0x43aa89,0x5101070,0x50f0580,0x50f0580,U,P],
    C:[0x4fcd700,0x64e0a40,0x438861,0x5101070,0x91a3c8,0x50f0580,FREE,0x50f0650,U,P],
    D:[0x4fcd700,0x64e01a8,0x434554,0x5101070,FREE,0x50f0580,FREE,FREE,U,0x50f06e0,U,P],
    W:[0x64e0938,0x4659e5,0x159fca0,S,0x64df480,0x91b3c4,Q,0x64e0028,0x64e09e8,
       FREE,FREE,0x50df4c0,FREE,0x50df400,0x64df498,FREE,U],
    K:[],
}
CACHE,LOCK,JSON=0x50db530,0x50dcaa0,0x5258aa0
LAYOUT[CACHE]=LAYOUT[R][:15]+[0x5258780,D,FREE,FREE,0x48c7510,C,FREE,FREE,U]
LAYOUT[LOCK]=LAYOUT[R][:16]+[JSON,D,FREE,0x4a37250,C,FREE,FREE,U]
LAYOUT[JSON]=[0x526b810,FREE,0x5259050,FREE,U]
VECTOR,VJ,VS=0x50dc740,0x5258520,0x525de60
LAYOUT[VECTOR]=LAYOUT[R][:15]+[VJ,D,FREE,FREE,0x4b64f60,C,FREE,FREE,U]
LAYOUT[VJ]=[VS,FREE,0x5259050,FREE,FREE,FREE,U]
LAYOUT[VS]=[0x5259050,0x58ce580,0x525a7b0,0x525c020,FREE,0x4effb80,0x64a4238,0x525a070,
            0x64a41c8,0x64df520,0x64a4220,0x64df848,0x64a4220,0x64df520,FREE,U,0x525bbd0,0x525bbd0,U,P]
SLOTS = {0x64df520:0x1681da0,0x64df848:0x1681e40,0x64df480:0x6355830,0x64e0028:0x15020f0,0x64e09e8:0x15024a0,0x64df498:0x141e264,
         0x64e0990:0x1629690,0x64e0008:0x154ce40,0x64e0a10:0x15027d0,0x64dfc28:0x1457050,
         0x64e0b18:0x150b310,0x64df9f0:0x5c87d50,P:0x1680cab,0x64e0948:0x1500c10,
         0x64e0950:0x1500d20,0x64df6e8:0x141e3a0,0x64e0938:0x5cab560,0x64e09b8:0x5ca4d50,
         0x64e09c0:0x5ca4940,FREE:0x635de30,0x64df4b0:0x5ca84b0,0x64e0a40:0x5c3ee30,
         0x64e01a8:0x5c54b60}
LITERALS = {0x4659e5,0x91b3c4,0x432625,0x43b857,0x446b15,0x91c30a,0x43dbe3,0x43aa89,0x438861,0x434554}


def objects(path):
    out={}
    for file in sorted(path.glob('limits.limits*.o' if path.name=='write' else '*.o')):
        e=ELFFile(io.BytesIO(file.read_bytes()))
        for s in e.get_section_by_name('.symtab').iter_symbols():
            if s['st_info']['type']!='STT_FUNC' or not s['st_size']:
                continue
            sec=e.get_section(s['st_shndx'])
            if not any(k in s.name for k in ('deserialize_seq','9visit_seq','tracker_harness4main17h','limits..Limits','write_value','read_from_file','reload_if_changed','from_trait','deserialize_struct','any_inner','__FieldVisitor')): continue
            if s['st_value']==0 and s['st_size']==sec.data_size:
                if not (s.name not in out):
                    raise AssertionError()
                out[s.name]=(e,sec)
    return out


def fields(e,s):
    sym=e.get_section_by_name('.symtab')
    table=e.get_section_by_name('.rela'+s.name)
    if table:
        for r in table.iter_relocations():
            yield r['r_offset'],r['r_info_type'],r['r_addend'],sym.get_symbol(r['r_info_sym'])


def select(objs):
    def one(key,n=None):
        name,=[x for x,(_,s) in objs.items() if key in x and (n is None or s.data_size==n)]
        return name
    names={T:one('reload_if_changed',632),
           K:one('HeartbeatJailingConfig$GT$..deserialize..__FieldVisitor$u20$as$u20$serde_core..de..Visitor$GT$11visit_bytes')}
    for a,offsets in [(T,{0xc4:R}), (R,{0x179:A,0x1af:B,0x20f:J,0x227:D,0x299:M,0x2d0:C})]:
        e,s=objs[names[a]]
        for o,k,add,q in fields(e,s):
            if o in offsets:
                if not ((k,add)==(4,-4)):
                    raise AssertionError()
                names[offsets[o]]=ref_name(e,q).removeprefix('unlikely.')
    e,s=objs[names[J]]
    names[V],=[ref_name(e,q) for _,_,_,q in fields(e,s) if 'deserialize_struct' in ref_name(e,q)]
    if not ('any_inner' in names[M] and 'from_trait' in names[J]):
        raise AssertionError()
    if not (len(set(names.values()))==len(names)==10):
        raise AssertionError()
    return names


def jump_table(img,e,s,q,d):
    sec=e.get_section(q['st_shndx'])
    if not (sec.data()==bytes(28)):
        raise AssertionError()
    branches=[]
    for i,(o,k,add,sym) in enumerate(fields(e,sec)):
        if not ((o,k)==(4*i,2) and e.get_section(sym['st_shndx']).name==s.name):
            raise AssertionError()
        target=d+struct.unpack('<i',read(img,d+o,4))[0]
        if not (target==C+add-o and C<=target<C+s.data_size):
            raise AssertionError()
        branches.append(target)
    if not (len(branches)==7):
        raise AssertionError()
    return branches


# Adapted from RE-001-node115-clocked-writers/census.py for cold sections.
def unwind(img, elf, sec, row):
    syms = elf.get_section_by_name('.symtab')
    links = {r['r_offset']:syms.get_symbol(r['r_info_sym'])['st_shndx']
             for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations()}
    off, = [o-8 for o,k in links.items() if k==elf.get_section_index(sec.name)]
    data = elf.get_section_by_name('.eh_frame').data()
    src = data[off:off+4+struct.unpack_from('<I',data,off)[0]]
    va = row['fde']
    tgt = read(img,va,4+int.from_bytes(read(img,va,4),'little'))
    if not (dest(tgt,va,8)-4 == row['start']):
        raise AssertionError()
    if not (struct.unpack_from('<I',src,12)[0]==sec.data_size):
        raise AssertionError()
    if not (src[12:17]==tgt[12:17]):
        raise AssertionError()
    lsda = b''
    skip = 17
    if row['lsda'] is not None:
        skip = 21
        if not (dest(tgt,va,17)-4==row['lsda']):
            raise AssertionError()
        tab = elf.get_section(links[off+17])
        if not (tab.name == '.gcc_except_table.'+sec.name[6:].removeprefix('unlikely.')):
            raise AssertionError()
        lsda = tab.data()
        if not (lsda==read(img,row['lsda'],len(lsda))):
            raise AssertionError()
    if not (src[skip:].rstrip(b'\0') == tgt[skip:].rstrip(b'\0')):
        raise AssertionError()
    return dict(row,source_hex=src.hex(),target_hex=tgt.hex(),lsda_hex=lsda.hex(),
                same_fixed=src[:4]==tgt[:4] and src[skip:]==tgt[skip:])


def compare(img,frame,objs,names,a):
    e,sec=objs[names[a]]
    b=sec.data()
    t=read(img,a,frame['end']-a)
    if not (len(t)==len(b)):
        raise AssertionError()
    rows=[]
    mask=set()
    for (o,k,add,q),d in zip(fields(e,sec),LAYOUT[a],strict=True):
        name=ref_name(e,q)
        if not (b[o:o+4]==bytes(4) and dest(t,a,o)==d):
            raise AssertionError()
        if not (add==(20 if d==0x64f01d8 else -4)):
            raise AssertionError()
        row=dict(offset=o,kind=k,addend=add,destination=d,symbol=name)
        if k==9:
            if not (img.relative[d]==SLOTS[d]):
                raise AssertionError()
            row['relative']=SLOTS[d]
        elif k==4:
            if not (b[o-1] in (0xe8,0xe9)):
                raise AssertionError()
            if d in names:
                if not (name.removeprefix('unlikely.')==names[d]):
                    raise AssertionError()
        else:
            if not (k==2):
                raise AssertionError()
            if d in LITERALS:
                raw=data(e,q)
                if not (raw and raw==read(img,d,len(raw))):
                    raise AssertionError()
                row['literal']=raw.hex()
            elif d==0x91a3c8:
                row['branches']=jump_table(img,e,sec,q,d)
            elif d in (0x64f01c0,0x64f01d8):
                if not ('build_mode9ARGUMENTS' in name and d-add-4==0x64f01c0):
                    raise AssertionError()
            elif d in (0x57b97a0,0x4fcd700,0x582a220):
                if not ('Display' in name):
                    raise AssertionError()
            elif d in (0x64a41c8,0x64a4220):
                src=struct.unpack('<II',data(e,q)[16:24])
                tgt=struct.unpack('<II',read(img,d+16,8))
                path=read(img,img.relative[d],int.from_bytes(read(img,d+8,8),'little'))
                if d==0x64a41c8:
                    if not (path.endswith(b'/serde_json/src/read.rs') and src==(597,9) and tgt==(570,9)):
                        raise AssertionError()
                else:
                    if not (path.endswith(b'/serde_json/src/de.rs') and src==tgt==(1750,17)):
                        raise AssertionError()
                row.update(source_coordinates=src,target_coordinates=tgt,location_equal=src==tgt)
            else:
                if not (d in (0x63fe250,0x63fe278,0x64a4238)):
                    raise AssertionError()
        rows.append(row)
        mask.update(range(o,o+4))
    if not (len(mask)==len(rows)*4):
        raise AssertionError()
    def accept(raw):
        return len(raw)==len(b) and all(i in mask or v==raw[i] for i,v in enumerate(b)) and all(
            dest(raw,a,r['offset'])==r['destination'] for r in rows)
    if not (accept(t) and not accept(t[:-1]) and not accept(t+b'\0')):
        raise AssertionError()
    for i in range(len(t)):
        wrong=bytearray(t)
        wrong[i]^=1
        if not (not accept(wrong)):
            raise AssertionError()
    return dict(start=a,end=frame['end'],symbol=names[a],source=b.hex(),target=t.hex(),fields=rows,
                raw=sum(x==y for x,y in zip(b,t)),fixed=len(b)-len(mask),frame=unwind(img,e,sec,frame))


def run(root):
    img=Image(TARGET.read_bytes())
    if not (sha(img.data)==SHA):
        raise AssertionError()
    print('Linux x86-64 node #115',SHA)
    ends=dict(load_fdes(img.data))
    frames={r['start']:dict(r,end=ends[r['start']]) for r in eh_frame_records(img.data)[1] if r['start'] in LAYOUT}
    objs=objects(root/'depth')
    names=select(objs)
    writers=objects(root/'write')
    names[W],=[x for x in writers if 'write_value17h' in x]
    objs.update(writers)
    e,s=objs[names[W]]
    for o,k,add,q in fields(e,s):
        if o in (0x143,0x1c9):
            names[S if o==0x143 else Q]=ref_name(e,q)
    out={}
    family=objects(root/'family')
    other_names=select(family)
    alternatives={}
    # The five black_box calls preserve the source ordering in family.rs.
    main,=[obj for name,obj in family.items() if 'tracker_harness4main17h' in name]
    main_edges=list(fields(*main))[:5]
    probes=[]
    for a,(pc,_,_,shim) in zip((0x50dad90,0x50dc740,0x50db0f0,CACHE,LOCK),main_edges,strict=True):
        key=ref_name(main[0],shim)
        if not ('read_from_file' in key and 'reify.shim' in key):
            raise AssertionError()
        unit,func=family[key]
        n,=[ref_name(unit,q) for _,kind,_,q in fields(unit,func) if kind==4]
        if not ('read_from_file17h' in n):
            raise AssertionError()
        e,s=family[n]
        probes.append(dict(main_offset=pc,shim=key,symbol=n,start=a,length=s.data_size))
        if a in (CACHE,LOCK):
            other_names[a]=n
        else:
            if not (ends[a]-a!=s.data_size):
                raise AssertionError()
            print('extent',hex(a),s.data_size,ends[a]-a)
            alternatives[a]=dict(start=a,end=ends[a],symbol=n,source=s.data().hex(),
                                 target=read(img,a,ends[a]-a).hex())
        for o,k,add,q in fields(e,s):
            fn=ref_name(e,q).removeprefix('unlikely.')
            if a in (LOCK,CACHE) and 'closure' in fn:
                if not (other_names[dest(read(img,a,s.data_size),a,o)]==fn):
                    raise AssertionError()
            if a==LOCK and 'from_trait' in fn:
                other_names[JSON]=fn
    if not (len(alternatives)==3):
        raise AssertionError()
    vector=objects(root/'vector')
    vn=select(vector)
    main,=[obj for name,obj in vector.items() if 'tracker_harness4main17h' in name]
    shim=ref_name(main[0],list(fields(*main))[1][3])
    if not ('reify.shim' in shim):
        raise AssertionError()
    for a,d,role in [(shim,VECTOR,'read_from_file17h'),(VECTOR,VJ,'from_trait'),(VJ,VS,'deserialize_seq'),
                     (VS,0x58ce580,'9visit_seq'),(VECTOR,0x4b64f60,'any_inner')]:
        e,s=vector[shim if a==shim else vn[a]]
        vn[d],=[ref_name(e,q) for _,kind,_,q in fields(e,s) if kind==4 and role in ref_name(e,q)]
    if not (read(img,0x50dca07,2)==b'\x31\xd2' and read(img,0x58ce619,4)==bytes.fromhex('4983c514')):
        raise AssertionError()
    probes.append(dict(main_offset=20,shim=shim,symbol=vn[VECTOR],start=VECTOR,length=859))
    for a in [0x58ce580,0x4b64f60]:
        b=vector[vn[a]][1].data()
        if not (len(b)!=ends[a]-a):
            raise AssertionError()
        print('extent',hex(a),len(b),ends[a]-a)
        alternatives[a]=dict(start=a,end=ends[a],symbol=vn[a],source=b.hex(),target=read(img,a,ends[a]-a).hex())
    for a in (A,B,C,D):
        if not (compare(img,frames[a],vector,vn,a)['source']==objs[names[a]][1].data().hex()):
            raise AssertionError()
    for a in LAYOUT:
        if a==CACHE:
            for closure in (A,B,C,D):
                r=compare(img,frames[closure],family,other_names,closure)
                if not (r['source']==out[closure]['source']):
                    raise AssertionError()
        row=(compare(img,frames[a],vector,vn,a) if a in (VECTOR,VJ,VS) else
             compare(img,frames[a],family,other_names,a) if a in (CACHE,LOCK,JSON)
             else compare(img,frames[a],objs,names,a))
        print(hex(a),ends[a]-a,'raw',row['raw'],'fixed',row['fixed'],'fields',len(row['fields']))
        out[a]=row
    rejected=out.pop(VS)
    if not (sum(f.get('location_equal') is False for f in rejected['fields'])==1):
        raise AssertionError()
    print('reject',hex(VS),'read.rs 597 vs 570')
    print('sum',len(out),sum(ends[a]-a for a in out),sum(r['raw'] for r in out.values()),
          sum(r['fixed'] for r in out.values()),sum(len(r['fields']) for r in out.values()))
    if not (out[A]['source']==out[B]['source'] and out[A]['fields'][2]['literal']!=out[B]['fields'][2]['literal']):
        raise AssertionError()
    controls={}
    for stage in ('default','wrong'):
        other=objects(root/stage)
        sel=select(other)
        for a in (T,R,J,K):
            x=other[sel[a]][1].data()
            same=x==objs[names[a]][1].data()
            if not (same==((stage,a) not in [('default',J),('wrong',K)])):
                raise AssertionError()
            if stage=='default' and a==J:
                mask={i for o,_,_,_ in fields(*other[sel[a]]) for i in range(o,o+4)}
                if not (sum(v!=w and i not in mask for i,(v,w) in enumerate(zip(x,read(img,J,277),strict=True)))==52):
                    raise AssertionError()
            if not same:
                print(stage,hex(a),len(x),'changed')
                controls[stage]=dict(start=a,symbol=sel[a],body=x.hex())
    if not ([i for i,(x,y) in enumerate(zip(bytes.fromhex(out[JSON]['source']),bytes.fromhex(out[J]['source']))) if x!=y]==[80,227]):
        raise AssertionError()
    gaps=list(alternatives.values())
    for a in (S,Q,M,V):
        e,s=objs[names[a]]
        t=read(img,a,ends[a]-a)
        if not (s.data_size!=len(t)):
            raise AssertionError()
        print('extent',hex(a),s.data_size,len(t))
        gaps.append(dict(start=a,end=ends[a],symbol=names[a],source=s.data().hex(),target=t.hex(),
                         fields=[[o,k,add,ref_name(e,q)] for o,k,add,q in fields(e,s)]))
    return dict(sha256=SHA,records=list(out.values()),probes=probes,rejected=rejected,controls=controls,gaps=gaps,inventory=inventory(img,ends))


def inventory(img,ends):
    previous=json.loads((BASE/'counts.json').read_bytes())
    def table(name):
        raw=gzip.decompress((BASE/(name+'.tsv.gzip')).read_bytes())
        if not (sha(raw)==previous[name]['sha256']):
            raise AssertionError()
        return list(csv.DictReader(raw.decode().splitlines(),delimiter='\t'))
    members={int(r['start'],16):r for r in table('members')}
    frontier={int(r['start'],16):r for r in table('frontier')}
    if not (len(members)==9899 and len(frontier)==1802):
        raise AssertionError()
    if not ({a for a in (M,S) if a in frontier and a not in members}=={M,S}):
        raise AssertionError()
    edges=[]
    def call(src,ip,d):
        if not (src<=ip and ip+5<=ends[src]):
            raise AssertionError()
        b=read(img,ip,5)
        if not (b[0]==0xe8 and dest(b,ip,1)==d):
            raise AssertionError()
        edges.append([src,ip,d,b.hex()])
    for src,ip,d in [(0x5a71e20,0x5a71e47,T),(0x5a71ee0,0x5a72115,0x57d1dc0),
                     (0x57d1dc0,0x57d1e58,W),(0x57d1dc0,0x57d1f31,R),
                     (M,0x4aef324,K),(M,0x4aef456,K),(J,0x5258119,V),
                     (W,0x50dd822,S),(W,0x50dd8a8,Q),(R,0x50dd0b8,M),(R,0x50dd02e,J),
                     (0x5a96140,0x5a9631b,VECTOR),(VECTOR,0x50dc95b,VJ),(VECTOR,0x50dca09,0x4b64f60),
                     (VJ,0x525856c,VS),(VS,0x525df21,0x58ce580),(S,0x5a72ae2,0x57d0b20),(S,0x5a72b2e,0x4e380c0)]:
        call(src,ip,d)
    for ip,d,key in [(0x5a72aa2,0x93b1f8,b'dry_run'),(0x5a72b08,0x93b1ff,b'latency_ema_jail_threshold'),
                     (0x5a72c68,0x93b1f8,b'dry_run'),(0x5a72c8f,0x93b1ff,b'latency_ema_jail_threshold')]:
        b=read(img,ip,7)
        if not (b[:3]==bytes.fromhex('488d35') and dest(b,ip,3)==d and read(img,d,len(key))==key):
            raise AssertionError()
    for ip,p,text in [(0x5a720a2,0x64b89c0,b'heartbeat_jailing_config'),
                      (0x5a720fe,0x64b8d08,b'node/src/consensus/heartbeat_tracker.rs'),
                      (0x57d1fe1,0x64b0c00,b'base/src/file_mod_time_tracker.rs'),
                      (0x4aefc67,0x649a3c0,b'rmp-serde/src/decode.rs')]:
        if not (dest(read(img,ip,7),ip,3)==p):
            raise AssertionError()
        n=int.from_bytes(read(img,p+8,8),'little')
        if not (read(img,img.relative[p],n).endswith(text)):
            raise AssertionError()
    if not (read(img,0x64b8d08+16,8)==struct.pack('<II',59,39)):
        raise AssertionError()
    if not ([img.relative[i] for i in (0x63fe268,0x63fe270)]==[0x1568980,0x155fd80]):
        raise AssertionError()
    if not (read(img,0x63fe278+16,8)==struct.pack('<II',219,20)):
        raise AssertionError()
    if not (read(img,0x64f01d8,4)==struct.pack('<I',3)):
        raise AssertionError()
    shared={a:set() for a in (A,B,C,D)}
    for row in table('external'):
        d=int(row['destination'],16)
        if d in shared:
            src=int(row['caller'],16)
            if not (members[src]['component']=='foundation'):
                raise AssertionError()
            call(src,int(row['site'],16),d)
            shared[d].add(src)
    if not (all(v=={0x50db930,0x50dbcb0,0x50dc030,0x50dc3d0,R} for v in shared.values())):
        raise AssertionError()
    # Count transport-internal calls and callers absent from the prior eight sets too.
    starts=sorted(ends)
    md=Cs(CS_ARCH_X86,CS_MODE_64)
    va,off,size=img.sections['.text']
    code=img.data[off:off+size]
    i=0
    direct={}
    while (i:=code.find(b'\xe8',i))!=-1 and i+5<=size:
        d=dest(code,va,i+1)
        if d in shared:
            ip=va+i
            src=starts[bisect.bisect_right(starts,ip)-1]
            ins=list(md.disasm(read(img,src,ends[src]-src),src))
            if not (any(u.address==ip and u.mnemonic=='call' for u in ins)):
                raise AssertionError()
            if not (d not in direct.setdefault(src,{})):
                raise AssertionError()
            direct[src][d]=ip
            if src not in shared[d]:
                call(src,ip,d)
        i+=1
    if not (set(direct)==shared[A]|{0x50dad90,0x50db0f0,CACHE,0x50dc740,LOCK,0x50dd140}):
        raise AssertionError()
    if not (all(s.keys()==shared.keys() for s in direct.values())):
        raise AssertionError()
    for src in sorted(direct):
        ins=list(md.disasm(read(img,src,ends[src]-src),src))
        if not (any(u.mnemonic=='call' and u.op_str=='0x159fca0' for u in ins)):
            raise AssertionError()
        if not (any(u.bytes[:3]==bytes.fromhex('488d15') and dest(u.bytes,u.address,3)==0x91c30a for u in ins)):
            raise AssertionError()
    updates=[]
    for a in (A,B,C,D,0x50dd140):
        if not (members[a]['component']=='transport'):
            raise AssertionError()
        updates.append([a,ends[a],'transport','foundation',members[a]['comparison']])
    if not (members[Q]['component']=='node-runtime'):
        raise AssertionError()
    updates.extend([[S,ends[S],'frontier','node-runtime','extent'],[M,ends[M],'frontier','vendored-crates','extent']])
    for a in sorted(set(direct)-members.keys()):
        if not (a not in members):
            raise AssertionError()
        updates.append([a,ends[a],'frontier' if a in frontier else 'outside','foundation',
                        'reloc' if a in (LOCK,CACHE,VECTOR) else 'extent'])
    print('shared readers',len(direct),'closures',len(shared),'unique bytes',sum(ends[a]-a for a in shared))
    from collections import Counter
    for a,end,old,new,state in updates:
        if not (end==ends[a]):
            raise AssertionError()
        if new=='vendored-crates':
            continue
        members[a]=dict(component=new,comparison=state,end=hex(end))
    if not (len(members)==9905):
        raise AssertionError()
    unique=sorted(members)
    if not (all(int(members[a]['end'],16)==ends[a]<=b for a,b in zip(unique,unique[1:]))):
        raise AssertionError()
    counts={c:Counter(r['comparison'] for r in members.values() if r['component']==c)
            for c in sorted({r['component'] for r in members.values()})}
    for c,stats in counts.items():
        print(c,sum(stats.values()),sorted(stats.items()))
    return dict(delta=updates,calls=edges,counts=counts,readers=[[a,ends[a]] for a in sorted(direct)])


if __name__=='__main__':
    if not (__debug__):
        raise AssertionError()
    result=json.dumps(run(Path(sys.argv[1])),indent=2,sort_keys=True)+'\n'
    path=HERE/'records.json'
    if sys.argv[2:]==['--write']:
        path.write_text(result)
    else:
        if not (path.read_text()==result):
            raise AssertionError()
