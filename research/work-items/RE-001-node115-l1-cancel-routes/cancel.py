"""RE-001 #3929. Follow both cancellation routes through their distinct finish calls."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
PACKET = 'research/work-items/RE-001-node115-l1-cancel-routes'
WORK = ROOT/'research/work-items'
MODEL = WORK/'RE-006-i3915-twap-user-cancel'
sys.path.insert(0,str(MODEL))
import verify as prior
from verify import ELFFile, sha, require
from byte_progress import compare

PREFIX = 'node115-l1-cancel-routes-'
CASES = {
    0x2d34a60: ('spot',0x233ca60,0x233c630,0x2d32af0,0x2d2d020,0x5a18550,0x48,
                [(0x22f2160,0x22f227d),(0x2c55040,0x2c551c3)]),
    0x2d34fc0: ('perp',0x233c7d0,0x233c2d0,0x2d32de0,0x2d2c6e0,0x5a17dd0,0x4d,
                [(0x22f2000,0x22f213b)]),
}


def build(route):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as d:
        tmp = Path(d)
        src = (MODEL/'user.rs').read_text()
        source = (prior.BASE/'crate/mymap.rs').read_bytes()
        require(sha(source)==prior.MAP,'map')
        (tmp/'mymap.rs').write_bytes(source)
        # The element fields tested by the filters are at +0 and +16.
        src = src.split('#[cfg(test)]\nmod tests')[0]
        src = src.replace('finish(',route+'_finish(').replace('Context',route.title()+'Context')
        src = src.replace('[u64; 13]',route.title()+'Running').replace('[u64; 11]',route.title()+'Trigger')
        src = src.replace('accept(v[0])','accept(v.market)').replace('accept(v[2])','accept(v.market)')
        src += """
#[repr(C)]
pub struct ROUTERunning { market: u64, rest: [u64;12] }
#[repr(C)]
pub struct ROUTETrigger { prefix: [u64;2], market: u64, rest: [u64;8] }
const _: () = {
    assert!(size_of::<(u64, ROUTERunning)>() == 112);
    assert!(size_of::<(u64, ROUTETrigger)>() == 96);
    assert!(std::mem::offset_of!(ROUTETrigger, market) == 16);
};
""".replace('ROUTE',route.title())
        (tmp/'user.rs').write_text(src)
        subprocess.run(['rustc','+1.95.0','--edition','2024','--crate-type','rlib',
                        '-Ccodegen-units=256','-Copt-level=3','-Coverflow-checks=yes',
                        '-Crelocation-model=pic','-Csave-temps','-Cllvm-args=-inline-threshold=250',
                        'user.rs'],cwd=tmp,check=True)
        found = {}
        for p in tmp.glob('*.rcgu.o'):
            elf = ELFFile.load_from_path(str(p))
            table = elf.get_section_by_name('.symtab')
            for s in table.iter_symbols():
                i = s['st_shndx']
                if s['st_info']['type']!='STT_FUNC' or not isinstance(i,int):
                    continue
                sec = elf.get_section(i)
                rel = elf.get_section_by_name('.rela'+sec.name)
                require(s['st_size']==sec.data_size and s['st_value']==0,'extent')
                fields = []
                if rel is not None:
                    require(rel['sh_info']==i,'RELA')
                    for r in rel.iter_relocations():
                        y = table.get_symbol(r['r_info_sym'])
                        label = y.name or elf.get_section(y['st_shndx']).name
                        fields.append((r['r_offset'],r['r_info_type'],r['r_addend'],label))
                found[s.name] = found[sec.name] = (sec.data(),fields)
                if s.name=='pending':
                    frame = prior.unwind(elf,i)
        code,fields = found['pending']
        helpers = [found[f[3]] for f in fields if f[1]==4 and f[3]!='_Unwind_Resume']
        return code,fields,helpers,frame,sha(src.encode())


def main():
    import struct
    sys.path.insert(0,str(WORK/'RE-001-node115-l1-ownership'))
    from inventory import own,classes,capstone
    im = own.Image(own.TARGET.read_bytes())
    require(sha(im.data)==prior.SHA,'target')
    fdes = {r['start']:r for r in prior.fde_extents.eh_frame_records(im.data)[1]}
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True

    def read(a,n):
        off = im.offset(a)
        return im.data[off:off+n]

    def body(a):
        return read(a,fdes[a]['end']-a)

    def calls(a):
        return {i.address:int(i.op_str,16) for i in md.disasm(body(a),a)
                if i.mnemonic=='call' and i.op_str.startswith('0x')}

    elf = ELFFile(prior.io.BytesIO(im.data))
    for name,addr,kind,fn in [('.rela.dyn',prior.MEMCMP,6,'memcmp'),('.rela.plt',0x64ee178,7,'_Unwind_Resume')]:
        section = elf.get_section_by_name(name)
        rel, = [r for r in section.iter_relocations() if r['r_offset']==addr]
        require(rel['r_info_type']==kind and
                elf.get_section(section['sh_link']).get_symbol(rel['r_info_sym']).name==fn,fn)
    require(im.relative[prior.FREE]==0x635de30 and im.relative[0x64efa28]==0x5cad7b0,'GOT')
    require(read(0x63f0a50,2)==b'\xff\x25' and
            0x63f0a56+struct.unpack('<i',read(0x63f0a52,4))[0]==0x64ee178,'PLT')
    print(prior.SHA,sha((MODEL/'user.rs').read_bytes()),prior.MAP)
    doc = dict(target=dict(sha256=prior.SHA,path=prior.NODE),windows=[],records=[])
    buf = bytearray()
    for a,(route,live,alt,finish,take,sibling,off,parents) in CASES.items():
        result = build(route)
        require(result==build(route),'repeat')
        code,fields,helpers,(cie,frame,lsda),rust_hash = result
        t = body(a)
        require(len(t)==len(code)==1370 and len(fields)==10,'length')
        for parent,site in parents:
            require(calls(parent)[site]==a,'caller')
        require(calls(finish)[finish+off]==take and len(body(take))==2361,'take')
        views = [0x2a81550,0x2a80cb0] if route=='spot' else [0x2a81a70,0x2a81140]
        require(set(views)<=set(calls(finish).values()),'conversion calls')
        x,ok = classes.normalize(md,body(finish),finish)
        y,good = classes.normalize(md,body(sibling),sibling)
        require(ok and good and x==y and body(finish)!=body(sibling),'finish analogue')
        spec = [(0xd3,9,'memcmp',prior.MEMCMP),(0x143,4,'binary_search_by',0x24c55a0),
                (0x260,4,'extend_desugared',live),(0x2e3,9,'memcmp',prior.MEMCMP),
                (0x353,4,'binary_search_by',0x24c55a0),(0x48b,4,'extend_desugared',alt),
                (0x4e6,4,route+'_finish',finish),(0x507,9,'_rjem_sdallocx',prior.FREE),
                (0x54e,9,'_rjem_sdallocx',prior.FREE),(0x556,4,'_Unwind_Resume',0x63f0a50)]
        # Resolutions test the operands only. Register original unlinked object bytes.
        require(prior.place(code,fields,a,spec)==t,'operand bindings')
        rels = [dict(offset=i,type=k,width=4,addend=b,symbol=n) for i,k,b,n in fields]
        stats = compare(code,t,rels)
        require(stats['relocation_qualified'] and stats['non_relocation_bytes']==1330,'text')
        for i,_,_,_ in fields:
            bad = bytearray(t)
            bad[i] ^= 1
            require(compare(code,bad,rels)['relocation_qualified'] and
                    prior.place(code,fields,a,spec)!=bad,'field mutation')
        for i in (0,700,1365):
            bad = bytearray(t)
            bad[i] ^= 1
            require(compare(code,bad,rels)['non_relocation_difference_offsets']==[i],'opcode')
        for damaged,records in ((code[:-1],fields),(code,fields[:-1])):
            try:
                prior.place(damaged,records,a,spec)
            except ValueError:
                continue
            raise ValueError('accepted truncated input')
        require(len(body(finish)) in (750,955),'extent')
        other, = [c for c in CASES if c!=a]
        require(prior.place(code,fields,other,spec)!=body(other),'cross-route substitution')
        for idx,destination in zip((2,5,6),CASES[other][1:4],strict=True):
            wrong = spec.copy()
            wrong[idx] = (*spec[idx][:3],destination)
            require(prior.place(code,fields,a,wrong)!=t,'wrong route')
        checked = []
        for v,(b,r) in zip([0x24c55a0,live,0x24c55a0,alt,finish],helpers,strict=True):
            ref = body(v)
            if v==finish:
                require(len(b)==320 and len(ref)!=len(b),'finish control')
                links = []
            else:
                if v==0x24c55a0:
                    links = [(i,9,'memcmp',prior.MEMCMP) for i in (0x44,0xe0,0x10a,0x16d,0x198)]
                else:
                    links = [(0x134,4,'btree..map..Iter',0x238ffe0 if v==live else 0x2385d50),
                             (0x183 if v==live else 0x184,4,'do_reserve_and_handle',0x231e050)]
                require(prior.place(b,r,v,links,len(ref))==ref,hex(v))
            checked.append(dict(start=v,source=b.hex(),target=ref.hex(),fields=r,bindings=links))
        f = fdes[a]
        c,h = bytearray(cie),bytearray(frame)
        struct.pack_into('<i',c,19,0x64efa28-f['cie']-19)
        struct.pack_into('<IIi',h,0,80,f['fde']+4-f['cie'],a-f['fde']-8)
        struct.pack_into('<i',h,17,f['lsda']-f['fde']-17)
        require(c==read(f['cie'],32) and h==read(f['fde'],84) and
                lsda==read(f['lsda'],len(lsda)),'exception data')
        print(route,hex(a),hex(f['end']),stats['raw_equal_bytes'],stats['non_relocation_bytes'],
              'finish',hex(finish),len(body(finish)),hex(take),'LSDA',len(lsda),rust_hash)
        evidence = PACKET+'/windows.json'
        doc['windows'].append(dict(id=PREFIX+f'{a:x}',component='orderbook',target='node115',
            label=f'{route} per-user two-map cancellation to {finish:#x} ({a:#x})',
            start=a,end=f['end'],target_body_sha256=sha(t),
            source=dict(path=PACKET+'/bodies.bin',encoding='binary',offset=len(buf),
                        length=len(code),body_sha256=sha(code)),
            boundary_basis='Full #115 .text FDE and compiler STT_FUNC, ten RELAs and exception data checked',
            source_kind='Independent Rust 1.95.0 orderbook cancellation probe',evidence=evidence,
            relocations=dict(path=evidence,pointer=['records',len(doc['records']),'relocations'])))
        doc['records'].append(dict(start=a,end=f['end'],source_offset=len(buf),source_body_sha256=sha(code),fields=spec,relocations=rels,helpers=checked,target_hex=t.hex(),
             caller_sites=parents,source_sha256=rust_hash,finish_calls=calls(finish),take=take,
             analogue=sibling,analogue_normalized_sha256=sha(x),frame=f,cie=cie.hex(),fde=frame.hex(),
             lsda=lsda.hex(),**stats))
        buf.extend(code)
    for filename,data in [('bodies.bin',buf),('windows.json',(json.dumps(doc,indent=1, sort_keys=True)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/filename).write_bytes(data)
        require((HERE/filename).read_bytes()==data,filename)
        print(filename,sha(data))
    if '--register' in sys.argv:
        require(HERE==ROOT/PACKET,'path')
        sys.path.insert(0,str(WORK/'RE-006-node115-orderbook-fde-rebuild'))
        import register
        register.PACKET,register.PREFIX = PACKET,PREFIX
        register.PINNED = ('bodies.bin','windows.json','README.md','cancel.py')
        register.main()


if __name__=='__main__':
    main()
