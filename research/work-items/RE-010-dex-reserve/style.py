"""RE-010 #3920. Test argument retention in the backtrace-style lookup."""
from replay import e, require, digest, code

STYLE = 0x5c9af30
READER = 0x5c81950
GOT = {
    0x64df4a0: ('_rjem_sdallocx',0x635de30),
    0x64df480: ('_rjem_malloc',0x6355830),
    0x64ec6d0: ('14read_contended',0x5c844a0),
    0x64ec5b0: ('22wake_writer_or_readers',0x5c847a0),
    0x64df498: ('12handle_error',0x141e264),
    0x64df4c0: ('16panic_in_cleanup',0x1680cab),
}
IMPORTS = {0x64ec6c8:'getenv',0x64df698:'strlen',0x64df508:'memcpy'}


def measure(base, deps, node, frames, relative, objects, joint=None):
    symbols = node.get_section_by_name('.dynsym')
    imports = {r['r_offset']:symbols.get_symbol(r['r_info_sym']).name
               for r in node.get_section_by_name('.rela.dyn').iter_relocations()
               if r['r_info_type']==6 and not r['r_addend']}
    bss = node.get_section_by_name('.bss')
    if joint is not None:
        return compare((joint,),node,frames,relative,objects,imports,bss,{"matches":{}},None)
    out = base/'style'
    out.mkdir()
    for name in ('base','l1'):
        e.shutil.copytree(base/name,out/name)
    e.shutil.copyfile(base/'l1_map.rs',out/'l1_map.rs')
    src = (base/'caps.rs').read_text()
    require(src.count('fn main() {')==1,'driver')
    amended = src.replace('fn main() {','fn main() {std::hint::black_box(std::env::var_os::<&str> as *const ());')
    (out/'caps.rs').write_text(amended)
    jem, = sorted(deps[0].glob('libtikv_jemallocator-*.rlib'))
    flags = ['rustc','+1.95.0','--edition=2024','-Awarnings','-Copt-level=3','-Coverflow-checks=yes',
             '-Ccodegen-units=16','-Clto=thin','-Csave-temps','--extern','support='+str(base/'libsupport-cap.rlib'),
             '--extern','tikv_jemallocator='+str(jem)]
    for dep in deps:
        flags += ['-L','dependency='+str(dep)]
    e.subprocess.run(flags+['caps.rs'],cwd=out,check=True)
    result = dict(inputs=[digest(src.encode()),digest(amended.encode())],control={},matches={})
    return compare((base,out),node,frames,relative,objects,imports,bss,result,base)


def compare(drivers,node,frames,relative,objects,imports,bss,result,base):
    seen = set()
    for driver in drivers:
        funcs = objects(driver)
        reader, = [s for s in funcs if '6getenv0' in s]
        style, = [s for s in funcs if '19get_backtrace_style' in s]
        for va,symbol in ((STYLE,style),(READER,reader)):
            (obj,sec), = funcs[symbol]
            frame = frames[va]
            raw = e.read(node,va,frame['end']-va,'.text')
            body = sec.data()
            fields = [dict(offset=o,width=4,kind=k,addend=a,symbol=s)
                      for o,k,a,s,_ in e.relas(obj,sec)]
            row = dict(symbol=symbol,frame=frame,body=body.hex(),target=digest(raw),fields=fields)
            if driver==base:
                if va==STYLE:
                    require(len(raw)==len(body)==252,'control length')
                    row['comparison'] = e.bp.compare(body,raw,fields)
                    require(row['comparison']['non_relocation_difference_offsets']==[91]
                            and body[89:96].hex()=='488db550feffff'
                            and raw[89:96].hex()=='488d9550feffff','RSI instead of RDX')
                else:
                    require(len(body)==306 and len(raw)==303,'control reader')
                print('control',hex(va),len(body),len(raw),'+91' if va==STYLE else 'length')
                result['control'][hex(va)] = row
                continue
            require(len(raw)==len(body),'extent')
            placed = bytearray(body)
            for f in fields:
                o,k,a,s = (f[n] for n in ('offset','kind','addend','symbol'))
                require(body[o:o+4]==bytes(4) and a==(4 if va==READER and o==54 else -4),'field')
                dst = e.destination(raw,va,o)-4-a
                f['destination'] = dst
                if k==2:
                    expected,tag = (0x64fffc0,'14SHOULD_CAPTURE') if va==STYLE else (0x64ffff0,'8ENV_LOCK')
                    require(dst==expected and tag in s and bss['sh_addr']<=dst+a+4<bss['sh_addr']+bss.data_size,
                            'static storage')
                elif k==4:
                    if dst==READER:
                        require(va==STYLE and o==97 and code(s)==reader,'reader binding')
                    elif dst==0x5c74b90:
                        require(va==STYLE and o==119 and '2io5error5Error' in s,'drop')
                    else:
                        require(dst==0x63f0a50 and s=='_Unwind_Resume','resume')
                elif k==9:
                    seen.add(dst)
                    if dst in IMPORTS:
                        require(IMPORTS[dst]==s==imports[dst],'import')
                        f['referent'] = s
                    else:
                        tag,target = GOT[dst]
                        require(tag in s and relative[dst]==target and target in frames,'GOT')
                        f['referent'] = target
                else:
                    raise ValueError('relocation kind')
                e.struct.pack_into('<i',placed,o,dst+a-va-o)
            comparison = e.bp.compare(body,raw,fields)
            require(placed==raw and comparison['relocation_qualified'],'placement')
            require(not e.bp.compare(body,bytes([raw[0]^1])+raw[1:],fields)['relocation_qualified'],'opcode')
            for i,f in enumerate(fields):
                bad = bytearray(raw)
                bad[f['offset']] ^= 1
                require(bad!=placed and e.bp.compare(body,bad,fields)['relocation_qualified'],'redirect')
                require(not e.bp.compare(body,raw,fields[:i]+fields[i+1:])['relocation_qualified'],'omitted')
            print('retained',hex(va),len(body),comparison['raw_equal_bytes'],len(fields))
            result['matches'][hex(va)] = dict(**row,comparison=comparison,
                                               unwind=e.unwind(node,frame,symbol,obj,sec))
    require(seen==GOT.keys() | IMPORTS.keys(),'GOT coverage')
    return result
