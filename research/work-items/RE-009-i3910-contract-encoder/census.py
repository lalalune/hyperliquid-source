"""RE-009 #3910. Contract store encoder, its exception edges and static Bytes table."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('rayon_probe', HERE.parent/'RE-009-i3910-checkpoint-rayon/census.py')
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
from check import SHA, frame, one, prior, require, sha, word
from visitor import function, read

WINDOW_PREFIX = 'node115-storage-contract-encoder-'
CODE, STORE, TABLE = 0x3916360, 0x3d48af0, 0x648c7d0
METHODS = [(0x44e5d50,30,'clone'), (0x161be20,120,'to_vec'), (0x161bd80,153,'to_mut'),
           (0x44e5d70,3,'is_unique'), (0x44e5d40,1,'drop')]
probe.SIZE.clear()
probe.SIZE.update({CODE:441, STORE:1916, 0x4199e30:332, 0x4592490:387, 0x41c6110:1270,
                   0x43cd0e0:421, **{va:n for va,n,_ in METHODS}})
dyn, md, target = probe.dyn, probe.md, probe.target
GOT = {**probe.GOT, 0x64df498:('handle_error',0x141e264)}
DIRECT = {0x4199e30:'6binary17h',0x4592490:'encode_inner',0x41c6110:'write_str',
          0x63f0a50:'_Unwind_Resume'}
ORDER = {CODE:[0x4592490,0x41c6110,TABLE,0x4199e30,0x64df4a0,0x43cd0e0,0x44330b,
               0x648c7f8,0x64df6b8,0x64df4a0,0x63f0a50,0x64df4c0]}


def obj_data(folder, name):
    hits = []
    for path in folder.glob('*.rcgu.o'):
        with path.open('rb') as f:
            elf = ELFFile(f)
            syms = elf.get_section_by_name('.symtab')
            for s in syms.get_symbol_by_name(name) or []:
                if not isinstance(s['st_shndx'],int):
                    continue
                sec = elf.get_section(s['st_shndx'])
                a = s['st_value']
                b = a+s['st_size']
                payload = sec.data()[a:b]
                rel = elf.get_section_by_name('.rela'+sec.name)
                refs = {}
                for r in rel.iter_relocations() if rel else []:
                    if a <= r['r_offset'] < b:
                        require((r['r_info_type'],r['r_addend'])==(1,0),'ABS64')
                        refs[r['r_offset']-a] = syms.get_symbol(r['r_info_sym']).name
                hits.append((payload,refs))
    return one(hits)


def static_table(folder, name):
    buf, refs = obj_data(folder,name)
    require(buf == bytes(40) == read(TABLE,40) and sorted(refs)==list(range(0,40,8)), 'table')
    records = []
    for i,(va,n,role) in enumerate(METHODS):
        key = refs[8*i]
        require('static_'+role+'17h' in key and dyn[TABLE+8*i]==('relative',va),'table binding')
        symbol, _ = probe.lookup(folder,key,True)
        require(symbol==key,'method')
        _, body = target(va)
        if role.startswith('to_') or role=='clone':
            raw, fields, _, _ = function(folder,key)
        else:
            raw, fields = obj_data(folder,key)
        require(len(raw)==n,'method extent')
        placed = bytearray(raw)
        for off,(sym,t,add) in fields.items():
            if role=='clone':
                require((off,sym,t,add)==(22,name,2,-4),'clone table')
                struct.pack_into('<i',placed,off,TABLE-4-va-off)
                continue
            slot = one(v for v in [0x64df498,0x64df480,0x64df508] if GOT[v][0] in sym)
            dest = GOT[slot][1]
            require(t==9 and add==-4 and raw[off:off+4]==bytes(4) and
                    dyn[slot]==('glob' if isinstance(dest,str) else 'relative',dest),'method GOT')
            struct.pack_into('<i',placed,off,slot-4-va-off)
        require(placed==body,'vtable method')
        records.append(dict(slot=hex(TABLE+8*i),target=hex(va),symbol=key,raw=raw.hex(),fields=fields))
        print('Bytes',role,hex(va),n,'bytes placed')
    return records


def panic_data(folder, refs):
    text, fields = obj_data(folder,refs[354][0])
    require(not fields and len(text)==34 and text==read(0x44330b,34),'format')
    loc, ptr = obj_data(folder,refs[361][0])
    path, fields = obj_data(folder,ptr[0])
    addr = 0x648c7f8
    native = read(addr,24)
    kind, va = dyn[addr]
    path = path.removesuffix(bytes(1))
    require(list(ptr)==[0] and not fields and kind=='relative' and len(loc)==24 and
            word(loc,8)==len(path) and word(native,8)==56 and loc[16:]==native[16:]==
            struct.pack('<II',392,9),'bounds Location')
    require(path.endswith(b'bytes-1.11.1/src/bytes.rs') and
            read(va,56).endswith(b'z_vendor/bytes/src/bytes.rs'),'path suffix')
    return dict(format=text.hex(),source_coordinates=loc[16:].hex(),target_location=native.hex(),
                target_path_sha256=sha(read(va,56)))


def callers():
    _, body = target(STORE)
    code = list(md.disasm(body,STORE))
    require(sum(i.size for i in code)==len(body),'store decode')
    sites = [(hex(i.address),i.bytes.hex()) for i in code if i.bytes[0]==232
             and i.address+5+word(i.bytes,1)==CODE]
    require([pc for pc,_ in sites]==['0x3d48ece','0x3d48fed'],'writer edges')
    print('Contract store',hex(STORE),sites)
    return dict(start=hex(STORE),length=len(body),sha256=sha(body),sites=sites)

def unwind(start, eh, src, lsda):
    pos, native = probe.frames[start], target(start)[0]
    obj_pos = eh.index(src)
    oc = frame(eh,obj_pos+4-word(src,4))
    cie = pos+4-word(native,4)
    tc = read(cie,4+word(read(cie,4),0))
    pad = len(src)-len(native)
    require(src[12:17] == native[12:17] and src[16]==4 and pad in (0,4) and
            src[21:]==native[21:]+bytes(pad), 'CFI')
    require(tc[:19]+bytes(4)+tc[23:] == oc and tc[9:14]==b'zPLR\0' and
            dyn[cie+19+word(tc,19)]==('relative',0x5cad7b0), 'personality')
    addr = pos+17+word(native,17)
    require(len(lsda)==52 and lsda==read(addr,len(lsda))
            and lsda!=read(addr+1,len(lsda)), 'LSDA')
    return dict(fde=hex(pos),source_fde=src.hex(),target_fde=native.hex(),
                cie=hex(cie),source_cie=oc.hex(),target_cie=tc.hex(),
                lsda=hex(addr),lsda_hex=lsda.hex())


def place(folder, start, name):
    _, eh = probe.lookup(folder,name,True)
    raw, refs, src, ls = function(folder,name)
    body = target(start)[1]
    require(len(raw)==len(body) and probe.resume==0x63f0a50,'length or PLT')
    record = unwind(start,eh,src,ls)
    placed = bytearray(raw)
    mask, relocs, bindings = set(), [], {}
    ins = {i.address+i.size-4:i for i in md.disasm(raw,0)}
    require(sum(i.size for i in ins.values())==len(raw), 'decode')
    for (off,(sym,kind,add)),dest in zip(sorted(refs.items()),ORDER[start],strict=True):
        inst = ins[off]
        require(add==-4 and raw[off:off+4]==bytes(4) and
                bindings.setdefault(sym,dest)==dest,'field')
        extra = {}
        if dest in DIRECT:
            require(kind==4 and DIRECT[dest] in sym and inst.bytes[0]==232,'direct')
        elif dest in GOT:
            label, child = GOT[dest]
            mode = 'glob' if isinstance(child,str) else 'relative'
            require(kind==9 and label in sym and 'rip' in inst.op_str and
                    dyn[dest]==(mode,child),'GOT')
            extra['binding'] = [mode,child if mode=='glob' else hex(child)]
        else:
            require(kind==2 and inst.mnemonic=='lea' and
                    ('Debug3fmt' if dest==0x43cd0e0 else 'anon.') in sym,'PC32')
        mask.update(range(off,off+4))
        struct.pack_into('<i',placed,off,dest+add-start-off)
        relocs.append(dict(offset=off,symbol=sym,type=kind,width=4,addend=add,
                           destination=hex(dest),**extra))
    require(len(mask)==4*len(refs) and placed==body,'placement')
    require(placed!=read(start+1,len(raw)) and placed[:-1]!=body,'boundaries')
    for off in range(len(placed)):
        placed[off] ^= 1
        require(placed!=body,'flip')
        placed[off] ^= 1
    for off in refs:
        bad = placed.copy()
        struct.pack_into('<i',bad,off,word(bad,off)+1)
        require(bad!=body,'destination shift')
    count = sum(a==b for a,b in zip(raw,body))
    print(hex(start), 'raw',count,'/',len(raw),'unmasked',len(raw)-len(mask),
          'RELA',len(refs),'LSDA',len(ls),'FDE',record['fde'])
    record.update(start=start,end=start+len(raw),symbol=name,raw_equal=count,
                  source_body_sha256=sha(raw),target_sha256=sha(body),relocations=relocs)
    record['source_offset'] = 0
    record['unmasked'] = len(raw)-len(mask)
    record['differences'] = [i for i in range(len(body)) if raw[i]!=body[i]]
    hits = []
    for va,pos in probe.frames.items():
        if word(read(pos,16),12)==len(body):
            candidate = read(va,len(body))
            if all(i in mask or x==y for i,(x,y) in enumerate(zip(candidate,raw))):
                hits.append(va)
    require(hits==[CODE],'duplicate')
    return raw,refs,record


def main(args):
    print('RE-009 #3910 Linux x86-64 node #115',SHA)
    folder = args.build/'explicit'
    links = callers()
    name,_ = probe.lookup(folder,'StoredCode$u20$as',True)
    raw,refs,r = place(folder,CODE,name)
    methods = static_table(folder,refs[217][0])
    panic = panic_data(folder,refs)
    # Keep unmatched complete compiler extents separate from the one credited adapter.
    gaps = {}
    for dest,key in [(0x4199e30,refs[241][0].removeprefix('.text.')), (0x4592490,refs[137][0]),
                     (0x41c6110,refs[158][0]), (0x43cd0e0,refs[327][0]), (CODE,'StoredCode$u20$as')]:
        sub = args.build/'derived' if dest==CODE else folder
        sym,_ = probe.lookup(sub,key,True)
        buf,edges,fde,ls = function(sub,sym)
        require(len(buf)==word(fde,12)!=probe.SIZE[dest],'control size')
        print('Unmatched',hex(dest),len(buf),'vs',probe.SIZE[dest])
        gaps[hex(dest)] = dict(symbol=sym,raw=buf.hex(),fields=edges,fde=fde.hex(),lsda=ls.hex())
    registry = prior.load_registry(ROOT)['windows']
    held = {}
    for w in registry:
        if w['target']!='node115':
            continue
        if w['start']<CODE+len(raw) and CODE<w['end']:
            require(w['id']==WINDOW_PREFIX+format(CODE,'x'),'overlap '+w['id'])
        if w['start'] in probe.SIZE and w['start'] not in (CODE,STORE):
            va = w['start']
            require(w['target_body_sha256']==sha(target(va)[1]),'helper extent')
            held[hex(va)] = w['id']
    require(len(held)==9,'support')
    doc = dict(target_sha256=SHA,store=links,records=[r],static_bytes=methods,
               prior=held,panic=panic,unmatched=gaps)
    for file,b in [('census.json',(json.dumps(doc,indent=2)+'\n').encode()),('bodies.bin',raw)]:
        if args.write:
            (HERE/file).write_bytes(b)
        require((HERE/file).read_bytes()==b,file)
    print('PASS unique, 441 flips, 12 redirected fields, shift, truncation, CFI, personality and LSDA',sha(raw))
    if args.register:
        register_storage()


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+"/bodies.bin", prefix+"/census.json"
    windows = []
    for r in records:
        start, end = r['start'], r['end']
        label = 'Contract store original bytecode MessagePack serializer'
        dep = None
        windows.append(dict(id=WINDOW_PREFIX+format(start, "x"), label=label,
                            component="storage", target="node115", dependency=dep,
                            start=start, end=end, evidence=c, target_body_sha256=r["target_sha256"],
                            source_kind="rustc 1.95.0 ThinLTO REVM 41.0.0 contract encoder",
                            boundary_basis="Complete ELF FDE, STT_FUNC, xrefs, CIE and CFI",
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
    require(len(new) == 1, "registered rows")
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
