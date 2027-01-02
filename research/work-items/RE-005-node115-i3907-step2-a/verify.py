"""RE-005 #3907. Compare actual Rust call targets before calculating placement."""
import io
import json
import os
from pathlib import Path
import re
import struct
import sys
import tempfile
import subprocess as sp
import capstone
from elftools.elf.elffile import ELFFile
from build import HERE, ROOT, W, PATH, OLD, ROW, old, joint, sha
from behavior import check_cases, x

if not __debug__:
    raise SystemExit("This verifier requires assertions")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HEADER, PAIR, COUNT, WRITE, OPT, RESERVE = 0x58292c0,0x4fb64c0,0x5b57470,0x5b571f0,0x5823bc0,0x5963a10
FUNCTIONS = {
    PAIR:r'8combined5tuple$', HEADER:'6Prefix5count', COUNT:'4Rows.*10SizeWriter',
    WRITE:'4Rows.*9VecWriter', OPT:'17encode_to_vec_ref.*3Opt', RESERVE:'reserve21do_reserve_and_handle.*3app$',
}
# Symbol assignments are fixed before comparing fields. Never take delta bytes from the ELF.
CALLEES = {**FUNCTIONS,0x5967f70:'write_view.*10SizeWriter',0x5967290:'write_payload.*10SizeWriter',
           0x59681d0:'write_view.*9VecWriter',0x5967060:'write_payload.*9VecWriter',
           0x59668d0:'count_extra',0x5b56f70:'count_entries',0x5822b90:'varint_usize.*10SizeWriter',
           0x5822910:'varint_usize.*9VecWriter',0x5963650:'11finish_grow.*3app',
           0x63f0a50:'^_Unwind_Resume$'}
GOT = {0x64df480:('^malloc$',0x6355830),0x64df498:('12handle_error$',0x141e264),
       0x64df4a0:('^_rjem_sdallocx$',0x635de30),0x64df508:('^memcpy$','memcpy'),
       0x64df520:('panic_const_add_overflow$',0x1681da0)}
LOCATION = {PAIR:0x64b0ef0, COUNT:0x64bcb78}
CS = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
CS.detail = True


def one(items):
    item, = items
    return item


def read(elf, va, size):
    off = one(elf.address_offsets(va,size))
    elf.stream.seek(off)
    return elf.stream.read(size)


def elf_at(path):
    return ELFFile(io.BytesIO(path.read_bytes()))


def symbols(elf):
    return {s.name:(s['st_value'],s['st_size']) for s in elf.get_section_by_name('.symtab').iter_symbols()
            if s.name and s['st_shndx'] != 'SHN_UNDEF'}


def dynamic(elf):
    out = {}
    for name in ('.rela.dyn','.rela.plt'):
        sec = elf.get_section_by_name(name)
        sym = elf.get_section(sec['sh_link'])
        for r in sec.iter_relocations():
            if r['r_info_type'] in (6,7,8):
                out[r['r_offset']] = (r['r_info_type'],sym.get_symbol(r['r_info_sym']).name
                                     if r['r_info_sym'] else r['r_addend'])
    return out


def plt(elf, dyn, addr):
    jump = next(CS.disasm(read(elf,addr,6),addr))
    assert jump.mnemonic == 'jmp' and jump.size == 6
    assert dyn[jump.address+6+jump.disp] == (7,'_Unwind_Resume')


def objfunc(objects, name):
    obj,section = one((o,sec) for o in objects for sec in o.iter_sections()
                      if sec.name in ('.text.'+name,'.text.unlikely.'+name))
    symbol = one(obj.get_section_by_name('.symtab').get_symbol_by_name(name))
    assert symbol['st_value']==0 and symbol['st_size']==section.data_size
    rela = obj.get_section_by_name('.rela'+section.name)
    assert obj.get_section(rela['sh_info']).name == section.name
    fields = []
    for r in rela.iter_relocations():
        s = obj.get_section(rela['sh_link']).get_symbol(r['r_info_sym'])
        assert s['st_value']==0 and r['r_addend']==-4
        fields.append((r['r_offset'],r['r_info_type'],r['r_addend'],
                       s.name or obj.get_section(s['st_shndx']).name))
    return section.data(),fields,sha(obj.stream.getvalue())


def target(image,va,size):
    off = image.offset(va)
    return image.blob[off:off+size]


def body(image,va):
    start,end = image.exact_fde(va)
    assert image.offset(va)==va-4096 and image.offset(end-1)==end-1-4096
    return target(image,start,end-start)


def destination(code,base,off):
    if isinstance(off, bool) or not 0 <= off <= len(code) - 4:
        raise ValueError("destination offset out of code: %r" % (off,))
    return base+off+4+struct.unpack_from('<i',code,off)[0]


def instruction_fields(code,va):
    ins = list(CS.disasm(code,va))
    assert sum(i.size for i in ins) == len(code)
    fields = {}
    for i in ins:
        if i.mnemonic=='call':
            if i.imm_size == 4:
                fields[i.address-va+i.imm_offset] = 4
            else:
                assert i.disp_size==4 and i.operands[0].mem.base==capstone.x86.X86_REG_RIP
                fields[i.address-va+i.disp_offset] = 9
        if i.mnemonic=='lea' and i.operands[1].mem.base==capstone.x86.X86_REG_RIP:
            fields[i.address-va+i.disp_offset] = 2
    return fields


def diff(a,b):
    assert len(a)==len(b)
    return [i for i,(u,v) in enumerate(zip(a,b)) if u!=v]


def history(d, image):
    # The historical tuple reaches separate bodies even after the native link.
    exe = elf_at(d/'target/release/app')
    tab = symbols(exe)
    name = one(k for k in tab if '$LP$A$C$B$RP$' in k and tab[k][1]==289)
    start,size = tab[name]
    code = read(exe,start,size)
    raw,fields,_ = objfunc([elf_at(p) for p in (d/'target/release/deps').glob('app-*.app.*.rcgu.o')],name)
    t = body(image,PAIR)
    assert len(t)==size==len(raw)
    mask = {p for o,*_ in fields for p in range(o,o+4)}
    assert not (set(diff(t,raw))|set(diff(code,raw))) - mask
    calls = []
    for off,pat in [(32,'Header376$'),(157,'Header376Niche$')]:
        field = one(r for r in fields if r[0]==off)
        fn = field[-1].removeprefix('.text.')
        addr,n = tab[fn]
        assert pat in fn and field[1]==4 and destination(code,start,off)==addr
        assert destination(t,PAIR,off)==HEADER
        calls.append(dict(operand=off,symbol=fn,linked=hex(addr),size=n,hex=read(exe,addr,n).hex()))
    assert calls[0]['linked']!=calls[1]['linked'] and calls[0]['hex']!=calls[1]['hex']
    return dict(symbol=name,va=hex(start),object_hex=raw.hex(),linked_hex=code.hex(),
                relas=fields,header_calls=calls,raw_equal=size-len(diff(raw,t)),fixed_equal=size-len(mask))


def xrefs(image):
    rows = []
    for start,site,dest in [(0x4e49b80,0x4e49c13,OPT),(0x4e49b80,0x4e49cb5,OPT),
                            (0x5823210,0x58232a9,0x581dc30),(0x581dc30,0x581df78,PAIR)]:
        code = body(image,start)
        ins = list(CS.disasm(code,start))
        assert sum(i.size for i in ins)==len(code)
        i = one(i for i in ins if i.address==site)
        assert i.mnemonic=='call' and i.operands[0].imm==dest
        rows.append(dict(owner=hex(start),end=hex(start+len(code)),site=hex(site),
                         target=hex(dest),hex=i.bytes.hex(),sha256=sha(code)))
    return rows


def prior(image):
    rows = json.loads((HERE/'prior.json').read_text())
    assert rows['target']==DIGEST
    for item in rows['windows']:
        s = item['source']
        with (ROOT/s['path']).open('rb') as f:
            f.seek(s['offset'])
            data = f.read(s['length'])
        assert sha(data)==s['body_sha256'] and data==body(image,int(item['va'],16))
    assert set(FUNCTIONS)<={int(item['va'],16) for item in rows['windows']}
    return rows['base']


def inspect(d,image):
    exe = elf_at(d/'app')
    dyn = dynamic(exe)
    tab = symbols(exe)
    objects = [elf_at(p) for p in d.glob('app.app.*.rcgu.o')]
    names = {va:one(k for k in tab if re.search(pattern,k)) for va,pattern in FUNCTIONS.items()}
    locs,results = {},{}
    for va,name in names.items():
        local,length = tab[name]
        linked = read(exe,local,length)
        raw,fields,object_hash = objfunc(objects,name)
        t = body(image,va)
        assert len(t)==length==len(raw)
        assert instruction_fields(t,va)==instruction_fields(linked,local)=={o:k for o,k,_,_ in fields}
        placed = bytearray(raw)
        mask = set()
        relas = []
        for off,kind,add,symbol in fields:
            assert raw[off:off+4]==bytes(4) and not mask.intersection(range(off,off+4))
            mask.update(range(off,off+4))
            linked_at = destination(linked,local,off)
            fn = symbol.removeprefix('.text.')
            if kind==4:
                addr = one(a for a,pat in CALLEES.items() if re.search(pat,fn))
                if fn=='_Unwind_Resume':
                    plt(exe,dyn,linked_at)
                else:
                    assert tab[fn][0]==linked_at
                    image.exact_fde(addr)
                    if addr in names:
                        assert fn==names[addr]
            elif kind==9:
                addr = one(a for a,(pat,_) in GOT.items() if re.search(pat,fn))
                assert dyn[linked_at]==((8,tab[fn][0]) if fn in tab else (6,fn))
            else:
                assert kind==2 and linked_at==tab[fn][0] and tab[fn][1]==24
                addr = LOCATION[va]
                rec = read(exe,linked_at,24)
                assert dyn[linked_at][0]==8
                path = dyn[linked_at][1]
                assert read(exe,path,37)==PATH.encode() and rec[8:]==struct.pack('<QII',37,78,9)
                assert target(image,addr,24)[8:]==rec[8:] and target(image,0x439c31,37)==PATH.encode()
                locs[hex(va)] = dict(record=hex(linked_at),path=hex(path),linked=rec.hex(),
                                     target=target(image,addr,24).hex(),target_va=hex(addr))
            struct.pack_into('<i',placed,off,addr+add-(va+off))
            assert destination(t,va,off)==addr
            relas.append(dict(offset=off,type=kind,addend=add,symbol=symbol,
                              linked=hex(linked_at),placed=hex(addr)))
        assert not (set(diff(t,raw))|set(diff(linked,raw))) - mask
        assert placed==t
        # Every displacement byte must affect an independently decoded binding.
        flips = 0
        for r in relas:
            for i in range(r['offset'],r['offset']+4):
                corrupt = bytearray(t)
                corrupt[i] ^= 1
                assert destination(corrupt,va,r['offset'])!=int(r['placed'],16)
                flips+=1
        results[hex(va)] = dict(end=hex(va+length),size=length,symbol=name,object_sha256=object_hash,
            local=hex(local),raw=raw.hex(),linked=linked.hex(),placed=placed.hex(),target_sha256=sha(t),
            raw_equal=length-len(diff(t,raw)),linked_equal=length-len(diff(t,linked)),
            fixed_equal=length-len(mask),placed_equal=length,relocations=relas,rejected_flips=flips)
    assert len({r['record'] for r in locs.values()})==2 and len({r['path'] for r in locs.values()})==1
    header = [r for item in results.values() for r in item['relocations'] if r['placed']==hex(HEADER)]
    assert len(header)==3 and len({r['linked'] for r in header})==1
    # Split the optional site alone. Its instruction and all non-fields stay identical.
    record = results[hex(PAIR)]
    split = bytearray.fromhex(record['linked'])
    disp = struct.pack('<i',tab[names[COUNT]][0]-int(record['local'],16)-161)
    split[157:161] = disp
    def shared(data):
        base = int(record['local'],16)
        row = results[hex(COUNT)]
        return {destination(data,base,32),destination(data,base,157),
                destination(bytes.fromhex(row['linked']),int(row['local'],16),155)} == {tab[names[HEADER]][0]}

    assert shared(bytes.fromhex(record['linked'])) and not shared(split)
    assert set(diff(split,bytes.fromhex(record['linked']))) <= set(range(157,161))
    gaps = {hex(a): tab[one(k for k in tab if re.search(CALLEES[a],k))][1]
            for a in (0x5822b90,0x5822910,0x5963650)}
    return dict(windows=results,locations=locs,shared_edges=header,other_local_sizes=gaps,
                split_control=disp.hex())


def main():
    if sys.argv[1:] not in ([], ["--record"]):
        raise SystemExit("usage: verify.py [--record]")
    os.sched_setaffinity(0,{max(os.sched_getaffinity(0))})
    W.mkdir(exist_ok=True,parents=True)
    image = x.load_image(expected=DIGEST)
    base = prior(image)
    print(HERE.name, 'issue #3907',base)
    print('python3 -B',str(HERE.relative_to(ROOT)/'verify.py'))
    print('Linux x86-64 node #115',DIGEST)
    rust = sp.check_output(['rustc','+1.95.0','-Vv'],text=True).strip()
    assert '59807616e1fa2540724bfbac14d7976d7e4a3860' in rust
    print(rust)
    node = ELFFile(io.BytesIO(image.blob))
    bindings = dynamic(node)
    plt(node,bindings,0x63f0a50)
    for addr,(_,v) in GOT.items():
        assert bindings[addr]==((8,v) if isinstance(v,int) else (6,v))
    for a in LOCATION.values():
        assert bindings[a]==(8,0x439c31)
    items = dict(target=DIGEST,base=base,rust=rust,xrefs=xrefs(image),
                 dynamic={hex(a):bindings[a] for a in sorted(set(GOT)|set(LOCATION.values()))},
                 harness={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in
                          [OLD/'lib.rs',ROW/'lib.rs',OLD/'jem_shim.rs']})
    with tempfile.TemporaryDirectory(dir=W) as tmp:
        root = Path(tmp)
        d = root/'base'
        items['old_inputs'] = old(d)
        items['baseline'] = history(d,image)
        print('wave1 linked header addresses',*(r['linked'] for r in items['baseline']['header_calls']))
        for j in range(2):
            d = root/('run'+str(j))
            inputs = joint(d,fixtures=j==0)
            assert items.setdefault('joint_inputs',inputs)==inputs
            observed = inspect(d,image)
            assert items.setdefault('joint',observed)==observed
            if j==0:
                items['behavior'] = check_cases(image,d)
            print('build',j+1,'all six objects and linked call bindings checked')
    print('VA bytes object_equal host_equal fixed_equal placed_equal flipped')
    for a,r in observed['windows'].items():
        print(a,*(r[k] for k in ('size','raw_equal','linked_equal','fixed_equal','placed_equal','rejected_flips')))
    print('3 header calls share',observed['shared_edges'][0]['linked'],'placed',hex(HEADER))
    print('distinct locations, common path, split call rejected')
    print('external local extents',observed['other_local_sizes'])
    print('static comparisons',len(items['behavior']['comparisons']),'mismatches',items['behavior']['differences'])
    data = json.dumps(items,sort_keys=True,indent=2)+'\n'
    print('records.json sha256',sha(data.encode()))
    if '--record' in sys.argv:
        (HERE/'records.json').write_text(data)
    else:
        assert data==(HERE/'records.json').read_text()

if __name__=='__main__':
    main()
