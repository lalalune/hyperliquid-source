"""#3917. Fresh Rust objects, complete FDE comparisons and empty-queue interpreter."""
import hashlib
import io
import json
import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path
from struct import iter_unpack, pack, unpack_from

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile
import trace as guest
from trace import TWINS, FLAT, NEXT, CONVERT, check, x
from byte_progress import compare as byte_compare

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
W = Path('work/i3917-step2-a')
SUPPORT = P.parent / 'RE-010-i3917-bridge-rebuild-word-collector/allocator.rs'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TRACK, LEAF, RESERVE = 0x4d33d30, 0x4d22a10, 0x5963a10
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
def remap_std():
    """Keep std paths at /rustc/COMMIT/ (as in 115) when the toolchain has rust-src installed."""
    sysroot = subprocess.check_output(['rustc', '+1.95.0', '--print', 'sysroot'], text=True).strip()
    info = subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True)
    commit = next(line.split()[1] for line in info.splitlines() if line.startswith('commit-hash:'))
    return '--remap-path-prefix=%s/lib/rustlib/src/rust=/rustc/%s' % (sysroot, commit)


RUST = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', remap_std()]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def one(seq):
    item, = seq
    return item


def dump(obj):
    return (json.dumps(obj, sort_keys=True, indent=2)+'\n').encode()


def build(directory):
    directory.mkdir()
    lib = directory/'libsupport.rlib'
    subprocess.run(RUST+['--crate-name=support','--crate-type=rlib','-Cembed-bitcode=yes',
                         SUPPORT,'-o',lib],check=True)
    output = {}
    for units in [16,2]:
        d = directory/str(units)
        d.mkdir()
        subprocess.run(RUST+['--crate-name=probe','--crate-type=bin','--emit=obj',
                             '-Coverflow-checks=yes','-Clto=thin',f'-Ccodegen-units={units}',
                             '--extern',f'support={lib}',P/'probe.rs','--out-dir',d],check=True)
        output[units] = {p.name:p.read_bytes() for p in sorted(d.glob('probe.probe.*.o'))}
        check(output[units], 'missing compiler objects')
    return output


class Objects:
    """Resolve the actual thin-LTO names, including alias symbols and local section references."""
    def __init__(self, files):
        self.symbols = {}
        self.code = {}
        for path, bits in files.items():
            elf = ELFFile(io.BytesIO(bits))
            check(elf['e_type']=='ET_REL' and elf['e_machine']=='EM_X86_64', 'object')
            table = elf.get_section_by_name('.symtab')
            for sym in table.iter_symbols():
                idx = sym['st_shndx']
                if not isinstance(idx,int) or sym['st_value']!=0:
                    continue
                sec = elf.get_section(idx)
                name = sym.name or sec.name
                if sym['st_info']['type'] not in ('STT_FUNC','STT_OBJECT','STT_SECTION'):
                    continue
                if sec.name.startswith('.text.'):
                    self.code[sec.name] = (path,sec)
                if name not in self.symbols:
                    self.symbols[name] = path,sec
                elif not self.symbols[name] or self.symbols[name][0]!=path:
                    self.symbols[name] = None

    def find(self, fragment):
        return one(s[6:] for s in self.code if fragment in s)

    def raw(self, sym):
        path, sec = self.symbols[sym]
        return sec.data()

    def rel(self, sym):
        path, sec = self.symbols[sym]
        elf = sec.elffile
        rs = elf.get_section_by_name('.rela'+sec.name)
        st = elf.get_section(rs['sh_link'])
        fields = []
        for r in rs.iter_relocations():
            s = st.get_symbol(r['r_info_sym'])
            check(s['st_value']==0, 'symbol offset')
            name = s.name or elf.get_section(s['st_shndx']).name
            fields.append((r['r_offset'],r['r_info_type'],r['r_addend'],name))
        return fields

    def snapshot(self,sym):
        path, sec = self.symbols[sym]
        return dict(symbol=sym,object=path,section=sec.name,raw=sec.data().hex(),
                    raw_sha256=sha(sec.data()),rela=self.rel(sym),size=sec.data_size)


def place(src, start, fields, targets):
    out = bytearray(src)
    for (off,kind,add,sym),dest in zip(fields,targets,strict=True):
        check(kind in (2,4,9) and add==-4 and out[off:off+4]==bytes(4),sym)
        out[off:off+4] = pack('<i',dest+add-start-off)
    return bytes(out)


def verify(image, files, report):
    data = image.blob
    prior = json.loads((P/'baseline.json').read_bytes())
    check(prior['node115']==SHA, 'historical input')
    c, alt = Objects(files[16]), Objects(files[2])
    fdes, refs, records, locations = {}, [], {}, []
    report.update(fdes=fdes,references=refs,windows=records,data=locations)
    def read(va,n):
        p = image.offset(va)
        return data[p:p+n]
    def body(va):
        _, end = image.exact_fde(va)
        b = read(va,end-va)
        check(image.offset(va)==va-4096 and image.offset(end-1)==end-4097, 'text offset')
        fdes.setdefault(hex(va),dict(end=hex(end),file_offset=hex(image.offset(va)),sha256=sha(b)))
        return b
    def insns(va):
        b = body(va)
        ins = list(MD.disasm(b,va))
        check(sum(t.size for t in ins)==len(b), 'incomplete disassembly')
        return ins
    def ref(va,pc,op):
        t = one(t for t in insns(va) if t.address==pc)
        check(t.mnemonic==op,'opcode')
        if op=='call':
            check(t.bytes[0]==0xe8,'direct call')
            dst = t.operands[0].imm
        else:
            check(t.operands[-1].mem.base==cs.x86.X86_REG_RIP,'RIP')
            dst = t.address+t.size+t.disp
        refs.append([hex(va),hex(pc),bytes(t.bytes).hex(),op,hex(dst)])
        return dst

    # Historical registry rows are inputs. A new registration cannot invalidate the replay.
    old = {}
    for k,r in prior['rows'].items():
        a = int(k,16)
        s = r['source']
        with open(s['path'],'rb') as f:
            f.seek(s['offset'])
            old[a] = f.read(s['length'])
        target = body(a)
        check(sha(old[a])==s['body_sha256'] and r['target_body_sha256']==sha(target)
              and a==r['start'] and a+len(target)==r['end']==a+len(old[a]), 'anchor '+k)
        if not r.get('relocations'):
            check(old[a]==target,'registered exact helper')
    # Resolve dynamic imports and registered local functions by their relocation records.
    elf = ELFFile(io.BytesIO(data))
    header = elf.get_section_by_name('.eh_frame_hdr')
    base = header['sh_addr']
    check(header.data()[:4]==bytes.fromhex('011b033b'),'header encoding')
    index = {base+a:base+b for a,b in iter_unpack('<ii',header.data()[12:])}
    check(len(index)==unpack_from('<I',header.data(),8)[0],'header count')
    text = image.named['.text']
    def frame(va):
        b = body(va)
        check(text['address'] <= va <= text['address']+text['size']-len(b),'.text')
        f = index[va]
        size, back, delta, extent = unpack_from('<IIiI',read(f,16))
        check(f+8+delta==va and extent==len(b),'indexed FDE')
        raw = read(f,size+4)
        fdes[hex(va)].update(fde=hex(f),cie=hex(f+4-back),raw_frame=raw.hex())
        return f
    dyn = elf.get_section_by_name('.dynsym')
    imports = {}
    for addr,info,add in iter_unpack('<QQq',elf.get_section_by_name('.rela.dyn').data()):
        if info & 0xffffffff == 6 and not add:
            imports.setdefault(dyn.get_symbol(info>>32).name,[]).append(addr)
    rel = image.relative()
    def got(fn):
        check(fn in old and old[fn]==body(fn),'function anchor')
        return one(a for a,d in rel.items() if d==fn)
    cmp_slot = one(imports['memcmp'])
    check(cmp_slot==0x64dfb50 and one(imports['memmove'])==0x64df568
          and one(imports['memcpy'])==0x64df508, 'interpreter slots')
    malloc, free = got(0x6355830), got(0x635de30)
    check((malloc,free)==(0x64df480,0x64df4a0),'allocator slots')
    cleanup, panic, unwrap, error = map(got,(0x1680cab,0x1680e60,0x1680c10,0x141e264))
    plt = elf.get_section_by_name('.plt')['sh_addr']
    resume = one(plt+16*(i+1) for i,r in enumerate(elf.get_section_by_name('.rela.plt').iter_relocations())
                 if r['r_info_type']==7 and dyn.get_symbol(r['r_info_sym']).name=='_Unwind_Resume')
    report['bindings'] = {hex(a):hex(rel[a]) for a in (malloc,free,cleanup,panic,unwrap,error)}
    report['bindings'].update(memcmp=hex(cmp_slot),memmove=hex(one(imports['memmove'])),
                              memcpy=hex(one(imports['memcpy'])),unwind_resume=hex(resume))

    def location(obj,symbol,addr):
        payload = obj.raw(symbol)
        off,k,add,path = one(obj.rel(symbol))
        check((off,k,add,len(payload))==(0,1,0,24) and payload==read(addr,24),'Location')
        length,line,col = unpack_from('<QII',payload,8)
        # Local section symbols refer to the same object even for merged string sections.
        sec = obj.symbols[symbol][1]
        refsec = sec.elffile.get_section_by_name(path)
        name = (refsec.data() if refsec else obj.raw(path))[:length]
        check(name==read(rel[addr],length),'Location path')
        locations.append(dict(address=hex(addr),raw=payload.hex(),path=name.decode(),
                              line=line,column=col,path_va=hex(rel[addr]),rela=obj.rel(symbol)))

    def chain(fn):
        root = c.find(fn+'17')
        off,k,d,wrapper = one(c.rel(root))
        check((off,k,d)==(1,4,-4) and c.raw(root)==b'\xe9'+bytes(4),'entry jump')
        f = c.rel(wrapper)
        check([r[0] for r in f]==[147,295,391,551,694,855,933] and
              all(r[1:3]==(4,-4) for r in f) and '6retain17' in wrapper,'retain RELA')
        flat,convert,nxt,tree,conv2,nxt2,unwind = [r[3] for r in f]
        check(convert==conv2 and nxt==nxt2 and unwind=='_Unwind_Resume'
              and 'retain_mut' in flat and 'ExtractIf' in tree
              and 'from_iter17' in convert and 'dying_next' in nxt,'retain dependencies')
        report[fn] = c.snapshot(root)
        return wrapper,flat,tree,convert,nxt

    keep,flat,tree,convert,nxt = chain('retain_active')
    other,neg_flat,neg_tree,_,_ = chain('retain_inactive')
    check(c.raw(keep)==c.raw(other),'unlinked wrappers')
    check([len(c.raw(s)) for s in (neg_flat,neg_tree)]==[1034,764],'inverse control')
    report['inverse'] = [c.snapshot(s) for s in (other,neg_flat,neg_tree)]
    # The helper's 16-unit build has different block placement. Retain its full extent.
    short = alt.find('dying_next17')
    check(nxt.split('.llvm.')[0]==short and len(c.raw(nxt))==958, 'iterator variant')
    report['other_extent'] = c.snapshot(nxt)
    report['other_convert'] = alt.snapshot(convert)
    check(alt.raw(convert)!=c.raw(convert),'conversion alternative')

    msg = ref(0x57f0a90,0x57f0fd9,'lea')
    loc = ref(0x57f0a90,0x57f0fe0,'lea')
    literal = c.raw(c.rel(flat)[2][3])
    check(literal==read(msg,32),'assertion bytes')
    locations.append(dict(address=hex(msg),message=literal.decode()))
    location(c,c.rel(flat)[3][3],loc)
    places = [ref(0x51dc470,pc,'lea') for pc in (0x51dc7fc,0x51dc80b)]
    for j,a in zip((4,6),places):
        location(alt,alt.rel(short)[j][3],a)

    placed = bytearray()
    candidates = []
    labels = {
        FLAT: 'VecDeque::retain_mut keeping active bridge members',
        CONVERT: 'Vec::from_iter consuming the member statistics tree',
        TWINS[0][1]: 'SmallMap::retain active bridge members, context +0x14d8',
        TWINS[1][1]: 'SmallMap::retain active bridge members, context +0x968',
    }

    def compare(obj,symbol,va,dests,roles,kinds,upgrade=False):
        src, fields, target = obj.raw(symbol),obj.rel(symbol),body(va)
        check(len(src)==len(target) and len(roles)==len(fields),'extent or role count')
        check([f[1] for f in fields]==kinds and all(t in f[3] for f,t in zip(fields,roles)), 'symbol role')
        ins = insns(va)
        starts = {t.address for t in ins}
        for t in ins:
            if t.group(cs.CS_GRP_JUMP):
                check(t.operands[0].type==cs.x86.X86_OP_IMM and t.operands[0].imm in starts,'branch')
        sites = {}
        for t in ins:
            if t.bytes[0]==0xe8:
                sites[t.address-va+1] = (4,t.operands[0].imm)
            elif any(o.type==cs.x86.X86_OP_MEM and o.mem.base==cs.x86.X86_REG_RIP for o in t.operands):
                sites[t.address-va+t.disp_offset] = (2 if t.mnemonic=='lea' else 9,t.address+t.size+t.disp)
        linked = place(src,va,fields,dests)
        check(linked==target,'placed '+hex(va))
        check(sites=={r[0]:(r[1],a) for r,a in zip(fields,dests)},'all call and data sites')
        fixed = set(range(len(src)))-{i for off,*_ in fields for i in range(off,off+4)}
        diffs = [i for i,(l,r) in enumerate(zip(src,target)) if l!=r]
        check(not fixed.intersection(diffs),'fixed differences')
        for i in fixed:
            bad = bytearray(src)
            bad[i] ^= 1
            check(place(bad,va,fields,dests)!=target,'fixed control')
        for j in range(len(fields)):
            check(place(src,va,fields[:j]+fields[j+1:],dests[:j]+dests[j+1:])!=target,'omission')
            for delta in (-1,1):
                check(place(src,va,fields,dests[:j]+[dests[j]+delta]+dests[j+1:])!=target,'redirect')
        check(byte_compare(linked,target,[])['raw_equal'],'repository comparison')
        check(not byte_compare(linked,read(va+1,len(target)),[])['raw_equal'],'shifted start')
        try:
            byte_compare(linked[:-1],target,[])
        except ValueError as e:
            check('extent' in str(e),'truncation diagnostic')
        else:
            raise ValueError('accepted truncation')
        f = frame(va)
        if va in (NEXT, CONVERT, TWINS[0][1], TWINS[1][1]):
            sec = obj.symbols[symbol][1]
            ls = sec.name.replace('.text.', '.gcc_except_table.')
            table = sec.elffile.get_section_by_name(ls).data()
            check(not sec.elffile.get_section_by_name('.rela'+ls) and read(f+16,1)==b'\x04',
                  'LSDA encoding')
            pointer = f+17+unpack_from('<i',read(f+17,4))[0]
            check(table and table==read(pointer,len(table)),'LSDA bytes')
            fdes[hex(va)].update(lsda=hex(pointer),lsda_raw=table.hex())
        baseline = prior['rows'][hex(va)]
        before = [i for i,(l,r) in enumerate(zip(old[va],target)) if l!=r]
        pending = []
        if upgrade:
            pointer = baseline['relocations']
            q = json.loads(Path(pointer['path']).read_bytes())
            for key in pointer['pointer']:
                q = q[key]
            pending = [(r['offset'],r['kind'],r['addend']) for r in q if r['width']==4]
            rest = [(r,d) for r,d in zip(fields,dests) if r[:3] not in pending]
            check(len(rest)+len(q)==len(fields) and before and
                  place(src,va,[r for r,d in rest],[d for r,d in rest])==old[va], 'prior bytes')
            row = {k:baseline[k] for k in ['id','component','target','start','end','target_body_sha256','dependency']
                   if k in baseline}
            row.update(label=labels[va],
                       source=dict(path=str(P/'placed.bin'),offset=len(placed),length=len(src),
                                   encoding='binary',body_sha256=sha(linked)),
                       boundary_basis='Complete node #115 FDE, compiler section and decoded call edges',
                       source_kind='Rust 1.95.0 ThinLTO object with all RELA fields placed',
                       evidence=str(P/'records.json'),relocations=None)
            candidates.append(row)
            placed.extend(linked)
        else:
            check(not before,'already exact')
        records[hex(va)] = dict(**obj.snapshot(symbol),raw_diffs=diffs,fixed_equal=len(fixed),
            historical_diffs=before,pending=pending,destinations=list(map(hex,dests)),
            placed_sha256=sha(linked),instructions=len(ins),placed_equal=len(linked),
            controls=dict(flips=len(fixed),omissions=len(fields),redirects=2*len(fields)))
        print(f'{va:#x} size {len(src)} unplaced {len(src)-len(diffs)} fixed {len(fixed)} '
              f'prior {len(src)-len(before)} placed {len(linked)}')

    compare(c,flat,FLAT,[cmp_slot,cmp_slot,msg,loc,panic],
            ['memcmp','memcmp','anon.','anon.','panicking5panic'],[9,9,2,2,9],True)
    compare(alt,short,NEXT,[free]*4+[places[0],unwrap,places[1],unwrap],
            ['sdallocx']*4+['anon.','unwrap_failed']*2,[9]*4+[2,9]*2)
    track = c.rel(tree)[1][3]
    leaf = c.rel(track)[0][3]
    check('remove_leaf_kv' in leaf,'leaf symbol')
    compare(c,track,TRACK,[LEAF,LEAF],[leaf,leaf],[4,4])
    for entry,retain,extract in TWINS:
        compare(c,tree,extract,[cmp_slot,TRACK],['memcmp',track],[9,4])
    reserve = c.rel(convert)[4][3]
    check('do_reserve_and_handle' in reserve,'reserve symbol')
    for sym,va in [(leaf,LEAF),(reserve,RESERVE)]:
        src, fields = c.raw(sym),c.rel(sym)
        target = body(va)
        fixed = set(range(len(src)))-{i for off,*_ in fields for i in range(off,off+4)}
        check(len(src)==len(target) and all(src[i]==target[i] for i in fixed),'helper '+hex(va))
        report[hex(va)] = dict(**c.snapshot(sym),fixed_equal=len(fixed))
    compare(c,convert,CONVERT,
            [error,malloc,NEXT,NEXT,RESERVE,NEXT,cleanup,NEXT,free,resume,cleanup,NEXT,resume,cleanup],
            ['handle_error','_rjem_malloc',nxt,nxt,reserve,nxt,'panic_in_cleanup',nxt,
             '_rjem_sdallocx','_Unwind_Resume','panic_in_cleanup',nxt,'_Unwind_Resume','panic_in_cleanup'],
            [9,9,4,4,4,4,9,4,9,4,9,4,4,9],True)

    # Both ExtractIf bodies fully match. Choose the copy by the decoded direct edge.
    for entry,retain,extract in TWINS:
        frame(entry)
        check(len(body(entry))==2509 and len(insns(entry))==518,'stats extents')
        check(ref(entry,entry+0x34,'call')==retain and ref(entry,entry+0x61,'call')==guest.POP,'stats path')
        check(ref(retain,retain+146,'call')==FLAT and ref(retain,retain+550,'call')==extract,'arm')
        targets = [FLAT,CONVERT,NEXT,extract,CONVERT,NEXT,resume]
        compare(c,keep,retain,targets,[flat,convert,nxt,tree,convert,nxt,'_Unwind_Resume'],[4]*7,True)
        targets[3] = one(b for _,_,b in TWINS if b!=extract)
        check(place(c.raw(keep),retain,c.rel(keep),targets)!=body(retain),'sibling swap')
        for pc in (entry+0x1d,entry+0x20,retain+0x23c,extract+0x127,extract+0x26a):
            va = image.fde(pc)[0]
            t = one(t for t in insns(va) if t.address==pc)
            refs.append([hex(va),hex(pc),bytes(t.bytes).hex(),t.mnemonic,t.op_str])
    totals = {key:sum(v['controls'][key] for v in records.values())
              for key in ('flips','omissions','redirects')}
    print('Caught',totals,'plus shifts, truncations and both valid sibling swaps')
    print('Replacement rows only',len(candidates),'bytes',len(placed))
    print('Matching exception table sizes',[len(bytes.fromhex(r['lsda_raw']))
                                             for r in fdes.values() if 'lsda_raw' in r])
    check(sum('lsda_raw' in r for r in fdes.values())==4,'exception records')
    return bytes(placed),dump(dict(schema_version=1,windows=candidates))


def live():
    # Deliberately outside the deterministic comparison. Print subsequent registrations.
    reg = json.loads(Path('research/byte-windows.json').read_bytes())
    check(reg['targets']['node115']['sha256']==SHA,'current registry')
    intervals = [(a,a+2509) for a,_,_ in TWINS]
    intervals += [(r['start'],r['end']) for r in json.loads((P/'candidates.json').read_bytes())['windows']]
    total,bridge,size = 0,0,0
    for path in [None]+reg['shards']:
        for r in (reg if path is None else json.loads(Path(path).read_bytes()))['windows']:
            if r['target']!='node115':
                continue
            total += 1
            a,b = r['start'],r['end']
            if r['component']=='bridge' and not r.get('dependency') and r.get('comparison_mode')!='extent-mismatch':
                bridge += 1
                size += b-a
            if any(a<end and first<b for first,end in intervals):
                print('overlap',path,r['id'],hex(a),hex(b),'exact',r['source']['body_sha256']==r['target_body_sha256'])
    print('Registry',len(reg['shards']),'shards plus inline',total,'rows, bridge aligned',bridge,size)


def main():
    W.mkdir(parents=True,exist_ok=True)
    os.environ.update(TMPDIR=str(W.resolve()),RAYON_NUM_THREADS='1',CARGO_NET_OFFLINE='true')
    version = subprocess.check_output(['rustc','+1.95.0','-vV'],text=True)
    check('59807616e1fa2540724bfbac14d7976d7e4a3860' in version and
          'host: x86_64-unknown-linux-gnu' in version,'compiler')
    print(P.name,SHA,platform.system(),platform.machine(),platform.python_version(),cs.__version__,elftools.__version__)
    image = x.load_image(expected=SHA)
    inputs = [P/'baseline.json',P/'probe.rs',SUPPORT,Path('src/bridge/src/small_map.rs'),
              Path('tools/x86_115.py'),Path('tools/elf_index.py'),Path('tools/fde_extents.py')]
    report = dict(issue=3917,packet=P.name,base=json.loads(inputs[0].read_bytes())['base'],target=SHA,
                  compiler=version,inputs={str(p):sha(p.read_bytes()) for p in inputs})
    with tempfile.TemporaryDirectory(dir=W) as tmp:
        d = Path(tmp)
        files = build(d/'one')
        check(files==build(d/'two'),'post-ThinLTO reproducibility')
        print('Two fresh serial builds agree at 16 and 2 CGUs')
        report['object_hashes'] = {n:{s:sha(b) for s,b in f.items()} for n,f in files.items()}
        linked,rows = verify(image,files,report)
        subprocess.run(RUST+['--cfg','trace',P/'probe.rs','-o',d/'trace'],check=True)
        report['cases'] = guest.replay(image,d/'trace')
        report['mutants'] = guest.controls(image,report['cases'])
        print('Matched',len(report['cases'])*2,'interpreted states, caught',len(report['mutants']),'semantic controls')
        for case in report['cases']:
            out = case['0x5afedf0']
            print(case['input'].split()[:2],'=>',out['result'].split()[0],
                  len(out['result'].split())-1,'survivors, released',out['freed'])
    for name,b in [('placed.bin',linked),('candidates.json',rows),('records.json',dump(report))]:
        (W/name).write_bytes(b)
        print(name,sha(b))
    if sys.argv[1:]==['--emit']:
        return
    for name in ('placed.bin','candidates.json','records.json'):
        check((P/name).read_bytes()==(W/name).read_bytes(),'drift '+name)


if __name__=='__main__':
    if sys.argv[1:]==['--live']:
        live()
    else:
        main()
