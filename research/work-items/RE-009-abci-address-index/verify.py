"""RE-009 #3923. Same address visitor on both sides of a dense index."""
import argparse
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
PROBE = Path('research/work-items/RE-002-node115-elf-root-lists')
A, GROUP, DROP, RESUME = 0x46a3480,0x41adc70,0x41c70d0,0x63f0a50
ADDRESS,COUNT = 0x648f6f8,0x648f680
ERR,ALLOC,GROW,FREE = 0x64df498,0x64df480,0x64e4d40,0x64df4a0
GOT = {ERR:(0x141e264,'handle_error'), ALLOC:(0x6355830,'malloc'),
       GROW:(0x43bbbf0,'grow_one'), FREE:(0x635de30,'sdallocx')}
FIELDS = {A:[ERR,ALLOC,ALLOC,ERR,GROW,ADDRESS,COUNT,GROUP,FREE,FREE,ERR,FREE,FREE,RESUME],
          GROUP:[DROP,DROP,DROP,RESUME]}
OLD = 'HKV<Leaf<[u8; 20], 0>, Leaf<[u8; 20], 1>>'
NEW = 'HKV<Leaf<[u8; 20], 0>, Leaf<[u8; 20], 0>>'


def build(dst,model):
    dst.mkdir()
    subprocess.run([*fold.base.BASE,'--crate-name=root','--out-dir',dst,PROBE/'root.rs'],check=True)
    (dst/'lists.rs').write_text(model)
    subprocess.run([*fold.base.BASE,'-Ccodegen-units=16','-Clto=thin','--emit=obj',
                    '--extern',f'root={dst}/libroot.rlib','--out-dir',dst,dst/'lists.rs'],check=True)
    return {u[1]:u for u in prior.functions([prior.read_object(p)
            for p in sorted(dst.glob('lists.*.o'))])}


def table(obj,name,t,va):
    from elftools.elf.elffile import ELFFile
    from io import BytesIO
    elf = ELFFile(BytesIO(obj.data))
    sec = elf.get_section_by_name(name)
    rel = elf.get_section_by_name('.rela'+name)
    require(sec and rel and sec.data() == t.read(va,40),'descriptor')
    symbols = elf.get_section(rel['sh_link'])
    links = []
    for r in rel.iter_relocations():
        require(r['r_info_type'] == 1 and r['r_addend'] == 0,'absolute pointer')
        sym = symbols.get_symbol(r['r_info_sym'])
        fn = sym.name or elf.get_section(sym['st_shndx']).name
        p = r['r_offset']
        dest = t.relative[va+p]
        require(('5visit17h' if p == 24 else '8children17h') in fn,'method')
        links.append(dict(offset=p,symbol=base.parallel.stable(fn),target=hex(dest),size=len(t.body(dest))))
    require([r['offset'] for r in links] == [24,32] and va not in t.relative,'slots')
    expected = [0x41f8050,0x43025f0] if va == ADDRESS else [0x14199b0,0x14196d0]
    require([t.relative[va+off] for off in (24,32)] == expected,'leaf links')
    return dict(raw=sec.data().hex(),pointers=links)


def measure(t,image,fs,a,u):
    code,fields = u[2:]
    native = t.body(a)
    relocs = prior.rows(fields)
    result = compare(code,native,relocs)
    require(result['relocation_qualified'],(a,result))
    edges = base.edges(t,a)
    require(sorted(edges) == [r[0] for r in fields] and
            [edges[p][1] for p in sorted(edges)] == FIELDS[a],'references')
    placed,links = bytearray(code),[]
    for p,k,add,ref,*_ in fields:
        ins,va = edges[p]
        require(add == -4 and code[p:p+4] == bytes(4),'RELA')
        row = dict(offset=p,site=hex(ins.address),target=hex(va),raw=ins.bytes.hex(),
                   symbol=base.parallel.stable(ref))
        if va in GOT:
            dest,token = GOT[va]
            require(k == 9 and token in ref and t.relative[va] == dest,row)
            row['destination'] = hex(dest)
        elif va in (ADDRESS,COUNT):
            require(k == 2 and ins.mnemonic == 'lea',row)
            row['descriptor'] = table(u[0],ref,t,va)
        else:
            require(k == 4 and ins.mnemonic == 'call',row)
            if va == RESUME:
                require(prior.imports(t)[va] == ref,'import')
            else:
                child = fs[ref.removeprefix('.text.')]
                require(('5group17h' if va == GROUP else 'drop_in_place') in ref,'symbol')
                row.update(source_length=len(child[2]),target_length=len(t.body(va)),
                           qualifies=prior.qualifies(child[2],t.body(va),child[3]))
        links.append(row)
        struct.pack_into('<i',placed,p,va-a-p-4)
    require(placed == native,'placement')
    src,dst = base.frame(u),image.frame(a)
    require((src['personality'],dst['personality']) == ('rust_eh_personality','0x5cad7b0'),'personality')
    status = unwind.cause(dict(src,personality=dst['personality']),dst)
    require(status in ('equal','padding') and src['lsda'] == dst['lsda'],'frame')
    mask = {p+i for p in edges for i in range(4)}
    for pos in range(len(native)):
        changed = bytearray(native)
        changed[pos] ^= 1
        require(compare(code,changed,relocs)['relocation_qualified'] == (pos in mask)
                and changed != placed,'mutation')
    if a == A:
        for p,wrong in [(256,COUNT),(429,ADDRESS)]:
            bad = bytearray(native)
            struct.pack_into('<i',bad,p,wrong-a-p-4)
            require(bad != placed and prior.qualifies(code,bad,fields),'masked redirect')
    return dict(start=a,end=a+len(code),fde=t.fdes[a],symbol=base.parallel.stable(u[1]),
                source_body_sha256=sha(code),target_body_sha256=sha(native),comparison=result,
                relocations=relocs,bindings=links,source_frame=src,target_frame=dst,unwind=status)


def replay(t,tmp):
    image = unwind.Image(t.data)
    source = (PROBE/'lists.rs').read_text()
    require(source.count(OLD) == 1,'probe')
    model = source.replace(OLD,NEW)
    ins,va = base.edges(t,0x37b96a0)[0x24]
    require(va == 0x646a3a8 and ins.address == 0x37b96c1,'caller')
    site = t.read(0x37b96b8,16)
    require(site[:4].hex() == '4883c748','offset')
    raw = t.read(va,40)
    refs = [t.relative.get(va+i) for i in range(0,40,8)]
    require(struct.unpack('<5Q',raw) == (0,72,8,0,0) and refs == [0x36d0910,None,None,A,0x46a0fb0],'parent')
    def run(name):
        fs = build(tmp/name,model)
        u = fs['root_15']
        hits = [x for x,f in t.fdes.items() if f['end']-x == len(u[2])
                and prior.qualifies(u[2],t.body(x),u[3])]
        require(hits == [A],('hits',hits))
        group, = [s[3] for s in u[3] if s[0] == 489]
        return u[2],measure(t,image,fs,A,u),measure(t,image,fs,GROUP,fs[group.removeprefix('.text.')])
    body,row,helper = run('first')
    require((body,row,helper) == run('second'),'repeat')
    for r in [row,helper]:
        c = r['comparison']
        print(hex(r['start']),'raw',c['raw_equal_bytes'],'/',c['bytes'],'outside',
              c['equal_non_relocation_bytes'],'fields',len(r['relocations']),
              'mutations',c['bytes'],'unwind',r['unwind'])
    controls = []
    for name,variant in [('distinct',source),('width',model.replace(NEW,NEW.replace('20','24')))]:
        u = build(tmp/name,variant)['root_15']
        require(not prior.qualifies(u[2],t.body(A),u[3]),name)
        controls.append(dict(name=name,size=len(u[2]),sha256=sha(u[2])))
        print('rejected',controls[-1])
    row['source_offset'] = 0
    return body,dict(target_sha256=SHA,inputs={str(p):sha(p.read_bytes()) for p in
                     (PROBE/'lists.rs',PROBE/'root.rs')},model_sha256=sha(model.encode()),
                     caller=site.hex(),table=hex(va),raw=raw.hex(),refs=refs,
                     records=[row],helper=helper,controls=controls)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    t = Target()
    require(sha(t.data) == SHA, 'node')
    print('RE-009 #3923', SHA)
    subprocess.run(['rustc','+1.95.0','-Vv'],check=True)
    os.environ['CARGO_BUILD_JOBS'] = '4'
    with tempfile.TemporaryDirectory(dir='work') as root:
        tmp = Path(root).resolve()
        code, report = replay(t,tmp)
    for name, raw in [('bodies.bin',code),('census.json',(json.dumps(report,indent=2,default=bytes.hex, sort_keys=True)+'\n').encode())]:
        print(name,sha(raw))
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, name)
