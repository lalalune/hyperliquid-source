"""RE-009 #3910. Persisted DbAccountInfo, from the table caller through the visitors."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
from contextlib import redirect_stdout
from tempfile import TemporaryDirectory
import io
import shutil

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('rayon_probe', HERE.parent/'RE-009-i3910-checkpoint-rayon/census.py')
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
from check import SHA, frame, one, prior, require, sha, word
from visitor import compare, function, read

WINDOW_PREFIX = 'node115-storage-account-visitor-'
ROOT_FN, KEY, SEQ = 0x3262b90, 0x2f96fe0, 0x2f92360
LABELS = {ROOT_FN:'DbAccountInfo persisted MessagePack map and array decoder',
          KEY:'DbAccountInfo field identifier byte visitor',
          SEQ:'DbAccountInfo sequence visitor'}
SIZES = {ROOT_FN:5937, KEY:230, SEQ:443, 0x3d48330:437}
probe.SIZE.update(SIZES)
GOT = {0x64e8c28:0x3463170, 0x64e8c30:0x3482f30, 0x64dfca8:0x16815e0,
       0x64e2580:0x348e980, 0x64df848:0x1681e40, 0x64df520:0x1681da0, 0x64df4c0:0x1680cab}
TABLES = {ROOT_FN:(0x6ffd00,[0,900,972,1872,1908,1924]), KEY:(0x654650,[0,36])}
# ELF destinations in RELA order. PC32 section bases exclude the addend.
ORDER = {
    ROOT_FN:[
        0x6ffd00,0x64e8c28,0x6ffd00,0x43c59d0,0x31d5e50,0x6ffd00,0x64e8c30,0x6ffd00,
        0x3244cc0,0x3350c00,0x34a3440,0x37f59d0,0x3151e90,0x64dfca8,KEY,0x6ffd00,
        0x30273d0,0x384afd0,KEY,0x384e2a0,0x64e2580,0x64622f0,0x4585a0,0x64622f0,
        0x4585a0,SEQ,0x37ee460,0x64dfca8,0x37eacc0,0x30273d0,0x64622f0,0x38577a0,
        0x64622f0,0x37eacc0,0x64622f0,0x64622f0,0x64e2580,0x4585a0,0x3350c00,
        0x793bef,0x7932e5,0x7932e7,0x46dd7f0,0x43351a,0x3046740,
        0x6464f60,0x64df848,0x6464fa8,0x64df848,0x6464f78,0x64df848,0x6464fa8,0x64df520,
        0x6464f78,0x64df520,0x6464f90,0x64df848,0x6464f60,0x64df520,0x6464fa8,0x64df520,
        0x6464f60,0x64df520,0x6464f78,0x64df520,
        0x30273d0,0x30273d0,0x30273d0,0x30273d0,0x64df4c0,0x30273d0,0x63f0a50,0x64df4c0],
    KEY:[0x654650],
    SEQ:[0x4585a0,0x4585a0,0x3d3cd00,0x6473f88,0x64df520],
}


def definition(folder, name):
    hits = []
    for path in folder.glob('*.rcgu.o'):
        with path.open('rb') as f:
            elf = ELFFile(f)
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if not isinstance(sym['st_shndx'], int):
                    continue
                section = elf.get_section(sym['st_shndx'])
                if (sym.name or section.name) != name:
                    continue
                pos = sym['st_value']
                n = sym['st_size'] or section.data_size
                payload = section.data()[pos:pos+n]
                require(len(payload)==n, 'symbol extent')
                refs = []
                rel = elf.get_section_by_name('.rela'+section.name)
                if rel:
                    symbols = elf.get_section(rel['sh_link'])
                    for r in rel.iter_relocations():
                        ptr = symbols.get_symbol(r['r_info_sym'])
                        base = elf.get_section(ptr['st_shndx'])
                        refs.append((r['r_offset'],r['r_info_type'],r['r_addend'],
                                     ptr.name or base.name,base.data(),ptr['st_value']))
                hits.append((payload,refs))
    return one(hits)


def literal(folder, name, dest):
    buf, refs = definition(folder,name)
    native = read(dest,len(buf))
    if not refs:
        require(buf == native != read(dest+1,len(buf)) and len(buf) in (1,22,32), 'constant')
        return dict(hex=buf.hex())
    off,kind,add,_,data,pos = one(refs)
    require((off,kind)==(0,1) and len(buf)==24 and buf[:8]==native[:8]==bytes(8), 'pointer')
    source = data[pos+add:pos+add+word(buf,8)]
    mode, va = probe.dyn[dest]
    target = read(va,word(native,8))
    require(mode=='relative' and len(source)==word(buf,8) and buf[16:]==native[16:], 'descriptor')
    if dest==0x64622f0:
        require(buf==native and source==target==b'failed to fill whole buffer', 'EOF')
    else:
        crate, suffix = ((b'serde_core',b'/src/de/value.rs') if dest==0x6473f88
                         else (b'rmp-serde',b'/src/decode.rs'))
        require(source.endswith(suffix) and crate+b'-' in source and
                target.endswith(b'z_vendor/'+crate+suffix) and source!=target, 'location path')
    return dict(source=buf.hex(),target=native.hex(),pointer=hex(va),target_text_sha256=sha(target))


def switches(folder, va, name, target, bases):
    base, ranges = TABLES[va]
    require(sorted(bases)==ranges[:-1], 'switch bases')
    buf, rel = definition(folder,'.rodata.'+name)
    require(buf==bytes(ranges[-1]) and len(rel)*4==len(buf), 'switch extent')
    data = bytearray()
    starts = {i.address for i in probe.md.disasm(target,va)}
    addends = []
    for k,kind,a,sym,_,pos in rel:
        require(k==len(data) and kind==2 and sym=='.text.'+name and pos==0, 'PC32 case')
        group = max(i for i in ranges if i<=k)
        require(va+a-k+group in starts,'case target')
        data.extend(struct.pack('<i',va+a-base-k))
        addends.append(a)
    require(data==read(base,len(data)) and data!=read(base+4,len(data)), 'case table')
    print('jump table',hex(base),len(rel),'PC32 entries')
    return dict(base=hex(base),offsets=ranges,addends=addends,sha256=sha(data))


def unwind(folder, va, name):
    symbol, eh = probe.lookup(folder,name,True)
    _,_,src,ls = function(folder,name)
    pos = probe.frames[va]
    native = probe.target(va)[0]
    c = pos+4-word(native,4)
    tc = read(c,4+word(read(c,4),0))
    oc = frame(eh,eh.index(src)+4-word(src,4))
    require(symbol==name and word(src,12)==SIZES[va], 'STT_FUNC and FDE')
    if va==ROOT_FN:
        require(oc==tc[:19]+bytes(4)+tc[23:] and tc[9:14]==b'zPLR\0' and
                probe.dyn[c+19+word(tc,19)]==('relative',0x5cad7b0) and len(ls)==80, 'personality')
    else:
        require(oc==tc and not ls and tc[9:12]==b'zR\0', 'simple CIE')
    return dict(fde=hex(pos),source_fde=src.hex(),target_fde=native.hex(),cie=hex(c),
                source_cie=oc.hex(),target_cie=tc.hex(),lsda=hex(pos+17+word(native,17)) if ls else None,
                lsda_hex=ls.hex())


def place(folder, va, name, literals, bindings, callees):
    refs, target, raw = compare(folder,name,va,SIZES[va])
    record = unwind(folder,va,name)
    ins = {i.address+i.size-4:i for i in probe.md.disasm(raw,0)}
    require(sum(i.size for i in ins.values())==len(raw),'instruction boundaries')
    placed, entries, bases = bytearray(raw), [], []
    for (k,(sym,kind,a)),dest in zip(sorted(refs.items()),ORDER[va],strict=True):
        i = ins[k]
        require(bindings.setdefault(sym,dest)==dest,'inconsistent symbol')
        if kind==4:
            require(i.bytes[0]==232 and a==-4,'call')
            callees.add(dest)
        elif kind==9:
            require('rip' in i.op_str and a==-4 and probe.dyn[dest]==('relative',GOT[dest]),'GOT')
            callees.add(GOT[dest])
        else:
            require(kind==2 and i.mnemonic=='lea' and 'rip' in i.op_str,'PC32')
            if sym=='.rodata.'+name:
                require(dest==TABLES[va][0],'switch location')
                bases.append(a+4)
            elif dest==0x46dd7f0:
                require('Display' in sym and a==-4,'format')
                callees.add(dest)
            else:
                require(a==-4,'data addend')
                if hex(dest) not in literals:
                    literals[hex(dest)] = literal(folder,sym,dest)
        struct.pack_into('<i',placed,k,dest+a-va-k)
        entries.append(dict(offset=k,width=4,type=kind,addend=a,symbol=sym,destination=hex(dest)))
    require(placed==target,'binding replay')
    for k in refs:
        shifted = placed.copy()
        struct.pack_into('<i',shifted,k,word(placed,k)+1)
        require(shifted!=target,'binding shift')
    mask = {j for k in refs for j in range(k,k+4)}
    peers = [start for start,pos in probe.frames.items() if word(read(pos,16),12)==len(raw)]
    hits = [start for start in peers if all(a==b or j in mask for j,(a,b) in
            enumerate(zip(raw,read(start,len(raw)),strict=True)))]
    require(hits==[va], 'masked FDE twin')
    record.update(same_length_fdes=len(peers),masked_hits=hits)
    print('unique outside RELA among',len(peers),'FDE starts of length',len(raw))
    if va in TABLES:
        record['switches'] = switches(folder,va,name,target,bases)
    record.update(start=va,end=va+len(raw),symbol=name,raw_equal=sum(x==y for x,y in zip(raw,target)),
                  source_body_sha256=sha(raw),target_sha256=sha(target),relocations=entries)
    return raw,refs,record


def expectations(folder):
    # Only the two 25-byte local Expected::fmt instantiations are relevant.
    found = {}
    for path in folder.glob('*.rcgu.o'):
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            for section in elf.iter_sections():
                if not section.name.startswith('.rela.data.rel.ro.'):
                    continue
                symbols = elf.get_section(section['sh_link'])
                for rel in section.iter_relocations():
                    symbol = symbols.get_symbol(rel['r_info_sym'])
                    name = symbol.name
                    if 'Expected' not in name or '.llvm.' not in name or symbol['st_size']!=25:
                        continue
                    raw, refs, _, _ = function(folder,name)
                    key, kind, add = refs[14]
                    require(len(refs)==1 and (kind,add)==(2,-4),'Expected::fmt')
                    text = definition(folder,key)[0]
                    table = elf.get_section(section['sh_info']).data()
                    require((rel['r_offset'],rel['r_info_type'],rel['r_addend'])==(24,1,0)
                            and section.num_relocations()==1 and text not in found,'vtable ABS64')
                    found[text] = table,raw,name
    result = []
    for label, va, dest, pcs in [
        (b'struct DbAccountInfo',0x646bdd0,0x38dba40,[0x37ee47b,0x37eace5,0x38577c5]),
        (b'field identifier',0x646c8b0,0x38db680,[0x37f59e7,0x384afe7,0x384e2b7])]:
        tab,raw,name = found[label]
        require(tab==read(va,32)==struct.pack('<4Q',0,0,1,0) and
                probe.dyn[va+24]==('relative',dest),'Expected vtable')
        for pc in pcs:
            i = one(probe.md.disasm(read(pc,7),pc))
            require(i.mnemonic=='lea' and 'rip' in i.op_str and
                    pc+7+word(i.bytes,3)==va,'Expected reference')
        ref = read(dest,25)
        addr = dest+18+word(ref,14)
        require(raw==ref[:14]+bytes(4)+ref[18:] and word(ref,19)==len(label)
                and read(addr,len(label))==label,'Expected literal')
        result.append(dict(label=label.decode(),symbol=name,table=hex(va),raw=tab.hex(),
                           sites=list(map(hex,pcs)),formatter=hex(dest),body=raw.hex(),data=hex(addr)))
    return result


def controls(folder, name, refs):
    tests = [('.text.'+name,0,'non-relocation mismatch'),
             ('.text.'+name,0x65f,'field'),
             ('.rela.rodata.'+name,16,'case target'),
             ('.gcc_except_table.'+name,5,'exception table and shift'),
             (refs[0x15d3][0],0,'constant')]
    for section,offset,expected in tests:
        with TemporaryDirectory(dir='work') as tmp:
            d = Path(tmp)/'body'
            shutil.copytree(folder,d)
            hits = []
            for p in d.glob('*.o'):
                with p.open('rb') as stream:
                    sec = ELFFile(stream).get_section_by_name(section)
                    if sec:
                        hits.append((p,sec['sh_offset']+offset))
            p,i = one(hits)
            data = bytearray(p.read_bytes())
            data[i] ^= 1
            p.write_bytes(data)
            try:
                with redirect_stdout(io.StringIO()):
                    place(d,ROOT_FN,name,{}, {},set())
            except ValueError as e:
                require(str(e)==expected,'unexpected mutation rejection')
                print('rejected',section,hex(offset),expected)
            else:
                raise ValueError('corrupt object admitted')


def main(args):
    print('RE-009 #3910 Linux x86-64 node #115',SHA)
    folder = args.build/'body'
    links = []
    for start, pc, child in [(0x3d4acf0,0x3d4af52,0x3d48330),(0x3d48330,0x3d4837b,ROOT_FN)]:
        ins = list(probe.md.disasm(probe.target(start)[1],start))
        i = one(i for i in ins if i.address==pc)
        require(i.bytes[0]==232 and pc+5+word(i.bytes,1)==child,'scan xref')
        links.append([hex(start),hex(pc),i.bytes.hex(),hex(child)])
    reader, _ = probe.lookup(folder,'12read_account',True)
    edge = one(function(folder,reader)[1].values())
    require(edge[1:]==(4,-4) and '9any_inner' in edge[0],'reader edge')
    names = {ROOT_FN:edge[0]}
    literals, bindings, callees = {}, {}, set()
    records, blob = [], bytearray()
    for va in LABELS:
        b,r,row = place(folder,va,names[va],literals,bindings,callees)
        if va==ROOT_FN:
            require(r[0x65f]==r[0x82a] and '__FieldVisitor' in r[0x65f][0]
                    and 'visit_seq' in r[0xf17][0], 'visitor edges')
            for loc, dest in [(0x65f,KEY),(0xf17,SEQ)]:
                names[dest] = r[loc][0].removeprefix('.text.')
                require('DbAccountInfo' in names[dest],'visitor owner')
            root_refs = r
        row['source_offset'] = len(blob)
        records.append(row)
        blob.extend(b)
    controls(folder,names[ROOT_FN],root_refs)
    vtables = expectations(folder)
    require(probe.resume==0x63f0a50, 'resume PLT')
    registry = prior.load_registry(ROOT)['windows']
    for entry in registry:
        for row in records:
            if entry['target']=='node115' and row['start']<entry['end'] and entry['start']<row['end']:
                require(entry['id']==WINDOW_PREFIX+format(row['start'],'x'),'overlap '+entry['id'])
    held = {}
    for va in sorted((callees | {0x3d48330,0x38dba40,0x38db680}) - {KEY,SEQ,probe.resume}):
        old = one(w for w in registry if w['target']=='node115' and w['start']==va)
        require(old['target_body_sha256']==sha(read(va,old['end']-va)),'helper hash')
        held[hex(va)] = old['id']
    rechecked = {}
    for k,child,n in [(0x17e,0x43c59d0,46),(0x1f7,0x31d5e50,1553),(0x2fe,0x3244cc0,2236),
                      (0x31f,0x3350c00,2058),(0x3b5,0x34a3440,263),(0x43e,0x3151e90,2066)]:
        name = root_refs[k][0].removeprefix('.text.')
        rr,_,bb = compare(folder,name,child,n)
        rechecked[hex(child)] = dict(symbol=name,refs=rr,body=bb.hex())
    for k,child,n in [(0x400,0x37f59d0,105),(0x75b,0x384afd0,105),(0x891,0x384e2a0,105),
                      (0x10b5,0x37ee460,116),(0x11d8,0x37eacc0,126),(0x1285,0x38577a0,126),
                      (0x1619,0x3046740,154)]:
        name = 'unlikely.'+root_refs[k][0]
        rr,_,bb = compare(folder,name,child,n)
        if k!=0x1619:
            off = min(rr)
            sym,kind,add = rr[off]
            tab,rel = definition(folder,sym)
            role = vtables[1 if k<0x1000 else 0]
            require((kind,add)==(2,-4) and tab.hex()==role['raw'] and
                    one(rel)[:4]==(24,1,0,role['symbol']) and
                    child+off+4+word(read(child+off,4),0)==int(role['table'],16),'visitor vtable')
        rechecked[hex(child)] = dict(symbol=name,refs=rr,body=bb.hex())
    gaps = {}
    for k,child,extent,n in [(0x70d,0x30273d0,235,56),(0xa9,0x3463170,718,715),
                             (0x2b2,0x3482f30,705,705),(0x9ac,0x348e980,780,798)]:
        name = root_refs[k][0].removeprefix('.text.')
        raw,rr,_,_ = function(folder,name)
        probe.SIZE[child] = n
        native = probe.target(child)[1]
        require(len(raw)==extent,'negative extent')
        mask = {j for off in rr for j in range(off,off+4)}
        diff = [j for j in range(n) if j not in mask and raw[j]!=native[j]] if n==extent else None
        require(n!=extent or diff and diff[0]==617,'negative helper')
        print('unplaced',hex(child),extent,'vs',n,'outside RELA',diff)
        gaps[hex(child)] = dict(symbol=name,source=raw.hex(),refs=rr,target_size=n,
                                target_sha256=sha(native),unmasked_diffs=diff)
    doc = dict(target_sha256=SHA,calls=links,records=records,literals=literals,unplaced=gaps,
               got={hex(k):hex(v) for k,v in GOT.items()},vtables=vtables,prior=held,helpers=rechecked)
    for f,b in [('census.json',(json.dumps(doc,indent=2)+'\n').encode()),('bodies.bin',blob)]:
        if args.write:
            (HERE/f).write_bytes(b)
        require((HERE/f).read_bytes()==b,f)
    print('PASS 3 new comparisons, 13 prior helpers, 2 vtables, shifted and corruption controls',sha(blob))
    if args.register:
        register_storage()


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+"/bodies.bin", prefix+"/census.json"
    windows = []
    for r in records:
        start, end = r['start'], r['end']
        label = LABELS[start]
        dep = "vendored-crates" if start == ROOT_FN else None
        windows.append(dict(id=WINDOW_PREFIX+format(start, "x"), label=label,
                            component="storage", target="node115", dependency=dep,
                            start=start, end=end, evidence=c, target_body_sha256=r["target_sha256"],
                            source_kind="rustc 1.95.0 ThinLTO DbAccountInfo visitor probe",
                            boundary_basis="Complete ELF FDE, STT_FUNC, xrefs, CFI and CIE",
                            source=dict(path=b, encoding="binary", offset=r["source_offset"],
                                        length=end-start, body_sha256=r["source_body_sha256"]),
                            relocations=dict(path=c, pointer=["records",len(windows),"relocations"])))
    return dict(windows=windows, evidence_sha256={b: bodies_sha, c: census_sha})


def register_storage():
    from register_census_delta import register
    index = ROOT/"research/byte-windows.json"
    shard = ROOT/"research/byte-windows/fp-storage.json"
    old = index.read_bytes()
    require(shard.relative_to(ROOT).as_posix() in json.loads(old)["shards"], "storage shard")
    register(HERE)
    doc, storage = json.loads(index.read_bytes()), json.loads(shard.read_bytes())
    new = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    require(len(new) == 3, "registered rows")
    storage["windows"].extend(new)
    doc["windows"] = [w for w in doc["windows"] if w not in new]
    shard.write_text(json.dumps(storage, separators=(",", ":"))+"\n", encoding="utf-8")
    fmt = dict(indent=2) if old.startswith(b"{\n") else dict(separators=(",", ":"))
    index.write_text(json.dumps(doc, ensure_ascii=False, **fmt)+"\n", encoding="utf-8")


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('build', type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    main(ap.parse_args())
