"""RE-009 #3923. OH row visitor at 0x4e1a9b0, static #115 replay."""
import argparse
from io import BytesIO
from elftools.elf.elffile import ELFFile
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'lists', 'research/work-items/RE-009-abci-row-lists/verify.py')
lists = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lists)
from dispatch import Target, compare, require, sha
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
base, fold, prior = lists.base, lists.fold, lists.prior

VISIT, ROW, CTOR = 0x4e1a9b0, 0x57e5a60, 0x4e1a960
NEW, DROP, VECTOR, GROUP = 0x3d66de0, 0x41c70d0, 0x3d6b420, 0x41ae280
RESUME = 0x63f0a50
GOT = {0x64df4f8:(0x141a020,'time_new'), 0x64df5a0:(0x141b1e0,'time_visit'),
       0x64df480:(0x6355830,'_rjem_malloc'), 0x64df498:(0x141e264,'handle_alloc_error')}
ROLES = {NEW:'7new_vec', DROP:'drop_in_place$LT$core..option..Option',
         VECTOR:'9visit_vec', RESUME:'_Unwind_Resume'}
ORDER = [0x64df4f8,0x64df5a0,0x64df480,NEW,DROP,VECTOR,0x64df498,RESUME]


def routes(t):
    table = 0x64b0310
    require([t.relative[table+k] for k in (0,24,32)] == [ROW,VISIT,CTOR], 'OH descriptor')
    require(struct.unpack('<QQ',t.read(table+8,16)) == (40,8), 'OH layout')
    refs = []
    for a,va,want in [(0x57b9ea0,0x57b9f9d,table), (VECTOR,0x3d6b495,0x647a600),
                      (VECTOR,0x3d6b518,0x6479f20), (VECTOR,0x3d6b549,GROUP)]:
        ins, = [i for i,v in base.edges(t,a).values() if i.address==va and v==want]
        require(ins.mnemonic == ('call' if want==GROUP else 'lea'), 'xref')
        refs.append(dict(parent=hex(a),site=hex(va),raw=ins.bytes.hex(),target=hex(want)))
    require(t.relative[0x647a600+24]==0x3d3eaf0 and t.relative[0x6479f20+24]==0x14199b0,'subvisits')
    require(t.read(0x3d6b4b1,9).hex()=='4c897c24184983c560','96-byte stride')
    return dict(xrefs=refs,table=hex(table),data=t.read(table,40).hex(),
                targets=[hex(t.relative[table+k]) for k in (0,24,32)])


def measure(t,image,a,unit,fs,bindings):
    _,symbol,code,fields = unit
    native = t.body(a)
    relocs = prior.rows(fields)
    result = compare(code,native,relocs)
    require(bool(len(code)==348 and result['relocation_qualified']),str(hex(a)))
    hits = [v for v,f in t.fdes.items() if f['end']-v==len(code)
            and prior.qualifies(code,t.body(v),fields)]
    require(hits==[VISIT],str(hits))
    edges = base.edges(t,a)
    require(sorted(edges)==[r[0] for r in fields],'coverage')
    placed,links = bytearray(code),[]
    for field,want in zip(fields,ORDER,strict=True):
        p,k,add,ref,*_ = field
        ins,v = edges[p]
        sym = ref.removeprefix('.text.')
        require(add==-4 and code[p:p+4]==bytes(4) and want==v,'operand')
        require(bindings.setdefault(v,sym)==sym and list(bindings.values()).count(sym)==1,'symbol')
        row = dict(offset=p,site=hex(ins.address),raw=ins.bytes.hex(),target=hex(v),
                   symbol=base.parallel.stable(ref))
        if v in GOT:
            addr,tag = GOT[v]
            require(k==9 and tag in ref and t.relative[v]==addr,'GOT')
            row.update(destination=hex(addr),destination_sha256=sha(t.body(addr)))
        else:
            require(k==4 and ins.mnemonic=='call' and ROLES[v] in ref,'call')
            if v==RESUME:
                require(prior.imports(t)[v]==ref,'unwind')
            else:
                b,rels = fs[sym][2:]
                row.update(source_size=len(b),target_size=len(t.body(v)),source_sha256=sha(b),
                           target_sha256=sha(t.body(v)),qualifies=prior.qualifies(b,t.body(v),rels))
        links.append(row)
        struct.pack_into('<i',placed,p,v-a-p-4)
    require(placed==native,'placement')

    require([link['qualifies'] for link in links if 'qualifies' in link]==[True,True,False],
            'constructor, drop and vector')
    src,dst = base.frame(unit),image.frame(a)
    require((src['personality'],dst['personality'])==('rust_eh_personality','0x5cad7b0'),'personality')
    status = unwind.cause(dict(src,personality=dst['personality']),dst)
    require(status=='equal' and src['lsda']==dst['lsda'],'unwind')
    require(dst['sites']==[(0,257,0,0),(257,8,323,0),(265,83,0,0)],'drop landing pad')
    mask = {p+i for p in edges for i in range(4)}
    for j in range(len(code)):
        bad = bytearray(native)
        bad[j] ^= 1
        require(compare(code,bad,relocs)['relocation_qualified']==(j in mask) and bad!=placed,'mutation')
    bad = bytearray(native)
    pair = (NEW,VECTOR)
    for p,(_,v) in edges.items():
        if v in pair:
            struct.pack_into('<i',bad,p,pair[1-pair.index(v)]-a-p-4)
    require(bool(compare(code,bad,relocs)['relocation_qualified'] and bad!=placed),'swapped helpers')
    print(hex(a),'size',len(code),'raw',result['raw_equal_bytes'],'outside',
          result['equal_non_relocation_bytes'],'fields',len(fields),'unwind',status,
          'mutations',len(code),'rejected swapped helpers','hits',list(map(hex,hits)))
    return dict(start=a,end=a+len(code),fde=t.fdes[a],symbol=base.parallel.stable(symbol),
                source_offset=0,source_body_sha256=sha(code),target_body_sha256=sha(native),
                comparison=result,relocations=relocs,bindings=links,source_frame=src,target_frame=dst,
                unwind=status,hits=hits)


def row_method(fs, name):
    method, = [u for k,u in fs.items() if 'run..Row$u20$as$u20$run..Item$GT$' + name in k]
    return method


def descriptor(t, fs):
    # Follow the PC-relative operand emitted by coercing &Row to &dyn Item.
    obj,_,_,refs = fs['as_item']
    (_,kind,add,name,index,offset), = refs
    require(bool((kind,add,offset)==(2,-4,0) and name.startswith('.data.rel.ro.')),'coercion')
    elf = ELFFile(BytesIO(obj.data))
    data = elf.get_section(index)
    require(data.name==name and data['sh_addralign']==8,'descriptor section')
    reloc = elf.get_section_by_name('.rela'+name)
    require(reloc['sh_info']==index,'descriptor owner')
    symbols = elf.get_section(reloc['sh_link'])
    slots = []
    for r in reloc.iter_relocations():
        sym = symbols.get_symbol(r['r_info_sym'])
        require(r['r_info_type']==1 and r['r_addend']==0 and sym['st_value']==0,'absolute pointer')
        section = elf.get_section(sym['st_shndx'])
        require(bool(section.name.startswith('.text.')),'function pointer')
        key = section.name.removeprefix('.text.')
        require(fs[key][0] is obj and fs[key][2]==section.data(),'complete local function')
        slots.append((r['r_offset'],key))
    drop, = [k for k in fs if 'drop_in_place$LT$run..Row$GT$' in k]
    expected = [(0,drop),(24,row_method(fs,'5visit')[1]),(32,row_method(fs,'6create')[1])]
    target = 0x64b0310
    native = t.read(target,40)
    def matches(raw, entries):
        return raw==native and entries==expected and all(
            prior.qualifies(fs[key][2],t.body(t.relative[target+n]),fs[key][3]) for n,key in entries)
    require(bool(matches(data.data(),slots)),'vtable')
    for j in range(40):
        bad = bytearray(native)
        bad[j] ^= 1
        require(not matches(bad,slots),'descriptor mutation')
    require(not matches(native,[slots[0],(24,slots[2][1]),(32,slots[1][1])]),'swapped slots')
    print('descriptor',hex(target),'40/40 file bytes, 3 function relocations, rejected 40 flips and swap')
    return dict(raw=data.data().hex(),kind='R_X86_64_64',addend=0,
                slots=[dict(offset=n,symbol=base.parallel.stable(key),
                            target=hex(t.relative[target+n])) for n,key in slots])


def replay(t,tmp,deps):
    source = (HERE/'row.rs').read_text()
    path = routes(t)
    image = unwind.Image(t.data)
    def build(name,model,threshold,cost):
        dst = tmp/name
        dst.mkdir()
        (dst/'run.rs').write_text(model)
        alloc, = deps.glob('libtikv_jemallocator-*.rlib')
        subprocess.run([*fold.base.BASE,'-Ccodegen-units=8','-Crelocation-model=pie',
                        '--crate-type=bin','-Clto=thin','-Csave-temps','-Clinker=true',
                        '-L',f'dependency={deps}','--extern',f'tikv_jemallocator={alloc}',
                        '--out-dir',dst,'run.rs','-Cllvm-args=-import-instr-limit=1000',
                        f'-Cllvm-args=-inline-threshold={threshold}',
                        f'-Cllvm-args=-inline-instr-cost={cost}'],check=True,cwd=dst)
        return {u[1]:u for u in prior.functions(
            [prior.read_object(p) for p in sorted(dst.glob('run.run.*.rcgu.o'))])}


    def run(name):
        fs = build(name,source,225,5)
        unit = row_method(fs,'5visit')
        bindings = {}
        row = measure(t,image,VISIT,unit,fs,bindings)
        drop, = [u for s,u in fs.items() if 'drop_in_place$LT$run..Row$GT$' in s]
        group, = [u for s,u in fs.items() if '7grouped' in s]
        helpers = []
        for a,u in [(ROW,drop),(NEW,fs[bindings[NEW]]),(CTOR,row_method(fs,'6create')),
                    (DROP,fs[bindings[DROP]]),(VECTOR,fs[bindings[VECTOR]]),(GROUP,group)]:
            code,fields = u[2:]
            native = t.body(a)
            ok = prior.qualifies(code,native,fields)
            require(ok==(a not in (GROUP,VECTOR)), str('helper '+hex(a)))
            frame, target_frame = base.frame(u),image.frame(a)
            bound = dict(frame)
            if bound['personality']=='rust_eh_personality':
                bound['personality']='0x5cad7b0'
            status = unwind.cause(bound,target_frame)
            refs = [(p,k,d,base.parallel.stable(s)) for p,k,d,s,*_ in fields]
            helpers.append(dict(start=a,symbol=base.parallel.stable(u[1]),
                                source_size=len(code),source_sha256=sha(code),fields=refs,
                                target_size=len(native),target_sha256=sha(native),
                                destinations=[(p,hex(v)) for p,(_,v) in base.edges(t,a).items()],
                                qualifies=ok,unwind=status))
            print('control',hex(a),len(code),len(native),ok,status)
        return unit[2],row,helpers,descriptor(t,fs)

    code,row,helpers,table = run('first')
    require((code,row,helpers,table)==run('again'),'repeat')
    controls = []
    for old,new in [('vec![None]', 'vec![None, None]'),
                    ('pair(out, [&self.0, &self.1])','pair(out, [&self.1, &self.0])'),
                    ('Error::WrongCount', 'Error::Missing')]:
        require(old in source,'control input')
        b,f = row_method(build('bad'+str(len(controls)),source.replace(old,new),225,5),'5visit')[2:]
        require(not prior.qualifies(b,t.body(VISIT),f),'negative')
        controls.append(dict(before=old,after=new,size=len(b),sha256=sha(b),fields=[x[0] for x in f]))
        print('rejected',old,'->',new,len(b))
    return code,dict(target_sha256=SHA,source_sha256=sha(source.encode()),records=[row],
                     controls=controls,route=path,helpers=helpers,descriptor=table)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--deps', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    t = Target()
    require(sha(t.data) == SHA, 'node')
    print('RE-009 #3923', SHA)
    subprocess.run(['rustc','+1.95.0','-Vv'],check=True)
    os.environ['CARGO_BUILD_JOBS'] = '4'
    with tempfile.TemporaryDirectory(dir='work') as root:
        tmp = Path(root).resolve()
        if not args.deps:
            fold.runner.dependencies(tmp/'deps')
        code, report = replay(t,tmp,(args.deps or tmp/'deps/release/deps').resolve())
    for name, raw in [('bodies.bin',code),('census.json',(json.dumps(report,indent=2,default=bytes.hex, sort_keys=True)+'\n').encode())]:
        print(name,sha(raw))
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, str(name))
