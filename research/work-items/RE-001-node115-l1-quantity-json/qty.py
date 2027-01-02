"""RE-001 #3929. Separate private quantity readers by both their success and error paths."""
import hashlib
import json
from pathlib import Path
import runpy
import struct
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
WORK = ROOT/'research/work-items'
PACKET = 'research/work-items/RE-001-node115-l1-quantity-json'
PREFIX = 'node115-l1-quantity-json-'
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import compare
sys.path.insert(0, str(WORK/'RE-008-alt-state-decoders'))
import census as C
ctx = runpy.run_path(str(WORK/'RE-010-i3925-vaults-ntl-json/check.py'))
read, dest, image, fs, v = [ctx[x] for x in ('read','dest','image','fs','v')]


def sha(x):
    return hashlib.sha256(x).hexdigest()


def model(out, k, name):
    files = sorted((out/k/'objects').glob('*.o'))
    if not (len(files)==16):
        raise AssertionError()
    pick = {}
    for o in map(C.Obj,files):
        for symbol,body,rel,*_ in o.funcs:
            if '3qty' not in symbol or name not in symbol:
                continue
            if 'Expected3fmt' in symbol:
                role = 'fmt'
            elif 'visit_seq' in symbol and 'StrRead' in symbol:
                role = 'seq'
            elif 'StrRead' in symbol and len(body)>1000:
                role = 'reader'
            elif len(body)==62 and 'serde_json' in symbol and 'visit_' in symbol:
                role = 'error'
            else:
                continue
            if not (role not in pick):
                raise AssertionError()
            pick[role] = (symbol,body,[(i,t,add,s.name) for i,t,s,add in rel])
    if not (set(pick)=={'reader','fmt','seq','error'}):
        raise AssertionError(pick.keys())
    return pick


def check_table(out,k,m,template,off):
    def sym(key,i):
        s, = [s for p,t,b,s in m[key][2] if i==p and t==2 and b==-4]
        return s
    table = sym('reader',off)
    if not (sym('reader',off+339)==table):
        raise AssertionError()
    string = sym('fmt',37)
    found = []
    for path in (out/k/'objects').glob('*.o'):
        with path.open('rb') as f:
            elf = ctx['ELFFile'](f)
            tab = elf.get_section_by_name('.symtab')
            for s in tab.iter_symbols():
                if s.name not in (table,string) or s['st_shndx']=='SHN_UNDEF':
                    continue
                sec = elf.get_section(s['st_shndx'])
                found.append(s.name)
                if s.name==table:
                    if not (sec.data()==struct.pack('<QQQQ',0,0,1,0)):
                        raise AssertionError()
                    r, = elf.get_section_by_name('.rela'+sec.name).iter_relocations()
                    if not ((r['r_offset'],r['r_info_type'],r['r_addend'])==(24,1,0)):
                        raise AssertionError()
                    if not (tab.get_symbol(r['r_info_sym']).name == m['fmt'][0]):
                        raise AssertionError()
                else:
                    i=s['st_value']
                    if not (sec.data()[i:i+len(template)]==template):
                        raise AssertionError()
    if not (sorted(found)==sorted([table,string])):
        raise AssertionError()


def visitor(d):
    rows = []
    for obj in map(C.Obj,(Path(d)/'release/deps').glob('*.priv_qty-*.rcgu.o.rcgu.o')):
        for s,code,r,*_ in obj.funcs:
            if all(x in s for x in ('first','NtliPriv','visit_seq','StrRead')):
                rows.append((s,code,[(i,k,a,d.name) for i,k,d,a in r]))
    row, = rows
    if not (len(row[1]) == 182):
        raise AssertionError()
    return row


def jump_offsets(out,k,name):
    found=[]
    for path in (out/k/'objects').glob('*.o'):
        with path.open('rb') as f:
            elf=ctx['ELFFile'](f)
            tab=elf.get_section_by_name('.symtab')
            for sym in tab.iter_symbols():
                if sym.name!=name or sym['st_shndx']=='SHN_UNDEF':
                    continue
                code=elf.get_section(sym['st_shndx'])
                rel=elf.get_section_by_name('.rela'+code.name)
                ref,=[r for r in rel.iter_relocations() if r['r_offset']==229]
                if not (ref['r_info_type']==2 and ref['r_addend']==-4):
                    raise AssertionError()
                target=tab.get_symbol(ref['r_info_sym'])
                table=elf.get_section(target['st_shndx'])
                if not (target['st_value']==0 and table.data()==bytes(132)):
                    raise AssertionError()
                offsets=[]
                for r in elf.get_section_by_name('.rela'+table.name).iter_relocations():
                    s=tab.get_symbol(r['r_info_sym'])
                    if not (s['st_shndx']==sym['st_shndx'] and s['st_value']==0):
                        raise AssertionError()
                    if not (r['r_info_type']==2 and r['r_offset']==4*len(offsets)):
                        raise AssertionError()
                    offsets.append(r['r_addend']-r['r_offset'])
                if not (len(offsets)==33 and len(set(offsets))==6):
                    raise AssertionError()
                found.append(offsets)
    result,=found
    return result


def siblings(doc,buf):
    # Cross-check 36 linker destinations against a distinct reader of the same type.
    groups=[[0x269d730,0x269de40],[0x25de660,0x25e08a0],[0x46a7390,0x46a8f20],
            [0x25df3b0,0x25e0f30,0x25e1640],[0x46a7a50,0x46a9530,0x46a9b40]]
    rows={r['start']:r for r in doc['records']}
    placed=0
    for group in groups:
        for a,b in zip(group,group[1:]+group[:1]):
            r=rows[a]
            i=r['source_offset']
            body=bytearray(buf[i:i+r['end']-a])
            peer=dict(rows[b]['bindings'])
            own=dict(r['bindings'])
            changes={off for off in own if own[off]!=peer[off]}
            table=728 if len(body) in (1542,1548) else 752
            if not (changes=={229,297,table,table+339}):
                raise AssertionError()
            for off in own:
                struct.pack_into('<i',body,off,peer[off]-a-off-4)
            if not (body != read(a,len(body))):
                raise AssertionError()
            for off in changes:
                struct.pack_into('<i',body,off,own[off]-a-off-4)
            if not (body==read(a,len(body))):
                raise AssertionError()
            r['binding_peer']=b
            placed+=len(body)
    print('cross-placed',placed)


def main(paths):
    independent = visitor(sys.argv[7])
    if not (independent == visitor(sys.argv[8])):
        raise AssertionError()
    excluded = {0x25decf0,0x25e0210,0x46a6d80,0x46a8910}
    tabs=set()
    if not (sha(image.data)==v.TARGET_SHA256):
        raise AssertionError()
    print(v.TARGET_SHA256)
    doc = dict(target=dict(sha256=v.TARGET_SHA256,path='artifacts/node/115/hl-node'),windows=[],records=[])
    buf=bytearray()
    for name,aa,bb in zip(('Sz','Ntli','Ntl'),paths[::2],paths[1::2],strict=True):
        signed = name=='Ntli'
        suffix = (' for '+name+'Priv').encode()
        template = (b'\x03i64' if signed else b'\x03u64')+bytes([192,len(suffix)])+suffix+b'\x00'
        for k in ('first','second'):
            if name=='Sz' and k=='second':
                continue
            aux = {'Sz':(0x2b93c30,), 'Ntli':(0x23bbc50,0x41fd040),'Ntl':(0x2d11460,0x41fb070,0x4d612c0)}[name]
            m = model(Path(aa),k,name)
            if not (m==model(Path(bb),k,name)):
                raise AssertionError()
            sym,code,fields=m['reader']
            jumps=jump_offsets(Path(aa),k,sym)
            if not (jumps==jump_offsets(Path(bb),k,sym)):
                raise AssertionError()
            off=728 if signed else 752
            err=1396+(6 if k=='second' else 0) if signed else 537
            check_table(Path(aa),k,m,template,off)
            for i,role in ((297,'seq'),(err,'error')):
                s, = [s for j,t,b,s in fields if i==j and t==4 and b==-4]
                if not (s.split('.llvm.')[0]==m[role][0].split('.llvm.')[0]):
                    raise AssertionError()
            parts=ctx['read_frames'](Path(aa),dict(body=code.hex(),kind=k),sym)
            if not (parts==ctx['read_frames'](Path(bb),dict(body=code.hex(),kind=k),sym)):
                raise AssertionError()
            rels = [dict(offset=i,type=t,width=4,addend=b,symbol=s) for i,t,b,s in fields]
            if not (len(rels)==40):
                raise AssertionError()
            hits=sorted(v.masked_hits(image.data,code,rels))
            print(name,k,len(code),'hits',*map(hex,hits))
            for a in hits:
                if not (fs[a]['end']==a+len(code)):
                    raise AssertionError()
                e=dest(a,err)
                tab=dest(a,off)
                if not (tab==dest(a,off+339) and read(tab,24)==struct.pack('<QQQ',0,0,1)):
                    raise AssertionError()
                fmt=image.relative[tab+24]
                text=dest(fmt,37)
                if not ((e in aux)==(read(text,len(template))==template)):
                    raise AssertionError()
                if e not in aux:
                    continue
                jt=dest(a,229)
                placed=struct.pack('<33i',*(a+i-jt for i in jumps))
                if not (placed==read(jt,132)):
                    raise AssertionError()
                seq=dest(a,297)
                print(hex(a),hex(seq),fs[seq]['end']-seq,hex(tab),hex(fmt),hex(text),hex(e))
                if not (dest(seq,152)==tab):
                    raise AssertionError()
                if not (read(a+296,1)==read(a+err-1,1)==b'\xe8'):
                    raise AssertionError()
                frames=ctx['frames'](a,parts)
                if not (len(parts[1])==64 and read(fs[a]['fde'],64)==bytes.fromhex(frames['fde'])):
                    raise AssertionError()
                error=ctx['compare'](e,m['error'])
                formatter=ctx['compare'](fmt,m['fmt'])
                if not (len(m['seq'][1])==(172 if signed else 182)):
                    raise AssertionError()
                visitor_row=ctx['compare'](seq,independent if signed else m['seq'])
                if not (tab not in tabs):
                    raise AssertionError()
                tabs.add(tab)
                t=read(a,len(code))
                stats=compare(code,t,rels)
                if not (stats['relocation_qualified'] and stats['non_relocation_bytes']==len(code)-160):
                    raise AssertionError()
                print('row',hex(a),stats['raw_equal_bytes'],len(code)-160)
                if a in excluded:
                    continue
                if not (fs[a]['end']-a==len(code)):
                    raise AssertionError()
                for bad in (code[:-1],code+b'\x00'):
                    try:
                        ctx['compare'](a,(sym,bad,fields))
                    except AssertionError:
                        continue
                    raise ValueError('accepted shifted extent')
                for j in (0,296,err-1):
                    bad=bytearray(t)
                    bad[j]^=1
                    if not (compare(code,bad,rels)['non_relocation_difference_offsets']==[j]):
                        raise AssertionError()
                bindings=[]
                for i,typ,add,s in fields:
                    if not (add==-4 and typ in (2,4,9)):
                        raise AssertionError()
                    bindings.append([i,dest(a,i)])
                for j in (297,off,off+339,err):
                    bad=bytearray(t)
                    bad[j]^=1
                    if not (compare(code,bad,rels)['relocation_qualified']):
                        raise AssertionError()
                    if not (a+j+4+struct.unpack_from('<i',bad,j)[0]!=dest(a,j)):
                        raise AssertionError()
                evidence=PACKET+'/windows.json'
                doc['windows'].append(dict(id=PREFIX+f'{a:x}',component='assets',target='node115',
                    label=f'{name}Priv JSON quantity reader via {seq:#x} ({a:#x})',
                    start=a,end=a+len(t),target_body_sha256=sha(t),
                    source=dict(path=PACKET+'/bodies.bin',encoding='binary',offset=len(buf),
                                length=len(code),body_sha256=sha(code)),
                    boundary_basis='Complete #115 .text FDE, Rust STT_FUNC, Expected vtable, integer error path and LSDA',
                    source_kind='Rust 1.95.0 private quantity model, existing MIT assets and vaults probes',
                    evidence=evidence,relocations=dict(path=evidence,pointer=['records',len(doc['records']),'relocations'])))
                doc['records'].append(dict(start=a,end=a+len(t),target=t.hex(),symbol=sym,
                    source_offset=len(buf),source_body_sha256=sha(code),
                    table=tab,jump_table=jt,jump_offsets=jumps,template=text,expected=template.hex(),visitor=visitor_row,error=error,
                    formatter=formatter,probe_sequence_bytes=len(m['seq'][1]),probe_sequence_sha256=sha(m['seq'][1]),
                    frame=frames,bindings=bindings,relocations=rels,**stats))
                buf.extend(code)
    if not (len(tabs)==17 and len(doc['windows'])==13):
        raise AssertionError()
    siblings(doc,buf)
    print('selected',len(buf),sum(x['raw_equal_bytes'] for x in doc['records']),
          sum(x['non_relocation_bytes'] for x in doc['records']))
    for filename,b in [('bodies.bin',buf),('windows.json',(json.dumps(doc,indent=1)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/filename).write_bytes(b)
        if not ((HERE/filename).read_bytes()==b):
            raise AssertionError()
        print(filename,sha(b))


def register_windows():
    import importlib.util
    path=WORK/'RE-006-node115-orderbook-fde-rebuild/register.py'
    spec=importlib.util.spec_from_file_location('quantity_registrar',path)
    register=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(register)
    register.PACKET,register.PREFIX=PACKET,PREFIX
    register.DEFAULT_SHARD='research/byte-windows/fp-assets.json'
    register.PINNED=('bodies.bin','windows.json','README.md','qty.py','build.py','inventory.py','delta.tsv')
    register.main()


if __name__=='__main__':
    main(sys.argv[1:7])
    if '--register' in sys.argv:
        if not (HERE==ROOT/PACKET):
            raise AssertionError()
        register_windows()
