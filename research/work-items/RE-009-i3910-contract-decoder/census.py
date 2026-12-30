"""RE-009 #3910. Persisted contract value and EIP-7702 error specialization."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('rayon_probe', HERE.parent/'RE-009-i3910-checkpoint-rayon/census.py')
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
from check import SHA, frame, one, prior, require, sha, word
from visitor import compare, function, read

WINDOW_PREFIX = 'node115-storage-contract-decoder-'
CODE, ERR, ARC, WRAP, SCAN = 0x3916520, 0x3046600, 0x38fe850, 0x3d484f0, 0x3d4b410
ANY, LEGACY, DEFAULT = 0x31a0a10, 0x5bde030, 0x64fdfc0
LENGTH, TEXT = 0x797980, 0x6464fd8
probe.SIZE.update({CODE:834, ERR:189, ARC:180, WRAP:393, ANY:2137, LEGACY:1346, 0x3d48830:313})
dyn, md, target = probe.dyn, probe.md, probe.target
GOT = {**probe.GOT, 0x64e6c78:('default_ref7DEFAULT', DEFAULT),
       0x64e6d88:('analyze_legacy', LEGACY), 0x64df490:('handle_alloc_error',0x141e251),
       0x64df480:('_rjem_malloc',0x6355830), 0x64df4a0:('_rjem_sdallocx',0x635de30)}
DIRECT = {ANY:'9any_inner', ERR:'6custom17h', 0x435059c:'OnceLock', ARC:'BytecodeInner',
          0x43bd910:'do_reserve_and_handle', 0x63f0a50:'_Unwind_Resume'}
ORDER = {
    CODE:[ANY,0x64e6c78,0x64e6d88,0x64df480,0x64df490,0x64df480,ERR,0x64e6c78,
          0x435059c,0x64df490,0x64df4c0,ARC,0x64df4c0,ARC,0x63f0a50,0x64df4c0],
    ERR:[LENGTH,TEXT,0x43bd910,0x64df508,0x64df4a0,0x63f0a50],
}


def xrefs():
    result = []
    for va, pc, destination in [(SCAN,0x3d4b675,WRAP), (0x3d48830,0x3d488d8,WRAP),
                                (WRAP,0x3d48536,CODE), (CODE,0x39167e3,ERR)]:
        _, body = target(va)
        ins = list(md.disasm(body, va))
        require(sum(i.size for i in ins) == len(body), 'caller extent')
        call = one(i for i in ins if i.address == pc)
        require(call.bytes[0] == 232 and pc+5+word(call.bytes,1) == destination, 'xref')
        result.append([hex(va),hex(pc),call.bytes.hex(),hex(destination)])
    return result


def symbol(folder, name, cold=False):
    hits = []
    for p in folder.glob('*.rcgu.o'):
        with p.open('rb') as stream:
            elf = ELFFile(stream)
            for s in elf.get_section_by_name('.symtab').iter_symbols():
                if s.name != name or not isinstance(s['st_shndx'], int):
                    continue
                section = elf.get_section(s['st_shndx'])
                require(s['st_value'] == 0 and section.data_size == s['st_size'], 'extent')
                if s['st_info']['type'] == 'STT_FUNC':
                    require(section.name == ('.text.unlikely.' if cold else '.text.')+name, 'section')
                    eh = elf.get_section_by_name('.eh_frame').data()
                    ls = elf.get_section_by_name('.gcc_except_table.'+name)
                    if cold:
                        rel = elf.get_section_by_name('.rela.eh_frame')
                        table = elf.get_section(rel['sh_link'])
                        rows = {}
                        for reloc in rel.iter_relocations():
                            idx = table.get_symbol(reloc['r_info_sym'])['st_shndx']
                            if isinstance(idx, int):
                                rows[reloc['r_offset']] = (elf.get_section(idx).name,
                                    reloc['r_info_type'],reloc['r_addend'])
                        pos = one(k for k,v in rows.items() if v==(section.name,2,0))-8
                        require(rows[pos+17]==(ls.name,2,0),'cold LSDA')
                    hits.append((eh,ls.data()))
                else:
                    hits.append(section.data())
    return one(hits)


def data_check(folder, refs, code_refs):
    revm = folder.parent/'revm'
    default = symbol(revm,code_refs[0x81][0])
    require(default == read(DEFAULT,16) == struct.pack('<QQ',0,3) and DEFAULT not in dyn, 'default')
    names = [refs[i][0] for i in (0x32,0x3d)]
    tables = []
    for p in folder.glob('*.rcgu.o'):
        with p.open('rb') as stream:
            elf = ELFFile(stream)
            section = elf.get_section_by_name(names[1])
            if section is None:
                continue
            lengths = elf.get_section_by_name(names[0]).data()
            require(lengths == read(LENGTH,24) and section.data() == read(TEXT,24) == bytes(24), 'tables')
            rel = elf.get_section_by_name('.rela'+names[1])
            tab = elf.get_section(rel['sh_link'])
            entries = []
            for index, r in enumerate(rel.iter_relocations()):
                off = 8*index
                require((r['r_offset'],r['r_addend'],r['r_info_type']) == (off,0,1), 'ABS64')
                name = tab.get_symbol(r['r_info_sym']).name
                actual = symbol(revm,name)
                n = struct.unpack_from('<Q',lengths,off)[0]
                mode, va = dyn[TEXT+off]
                require(mode=='relative' and len(actual)==n and actual==read(va,n)
                        and actual!=read(va+1,n), 'error text')
                entries.append([index,hex(TEXT+off),hex(va),name,n,actual.decode()])
            require(len(entries)==3 and entries[0][-1]!=entries[2][-1], 'error variants')
            tables.append(dict(default=default.hex(),lengths=lengths.hex(),messages=entries))
    return one(tables)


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
    require(len(lsda)=={CODE:64,ERR:16}[start] and lsda==read(addr,len(lsda))
            and lsda!=read(addr+1,len(lsda)), 'LSDA')
    return dict(fde=hex(pos),source_fde=src.hex(),target_fde=native.hex(),
                cie=hex(cie),source_cie=oc.hex(),target_cie=tc.hex(),
                lsda=hex(addr),lsda_hex=lsda.hex())


def place(folder, start, name):
    eh, ls = symbol(folder,name,cold=start==ERR)
    raw, refs, src, table = function(folder,('unlikely.' if start==ERR else '')+name)
    require(table == (ls if start==CODE else b''), 'section type')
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
            require(kind==2 and inst.mnemonic=='lea' and 'switch.table' in sym,'switch table')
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
    return raw,refs,record


def cleanup(folder, code, refs):
    # A private ArcInner drop exists in two CGUs. Only inspect the caller's object.
    hits = []
    for path in folder.glob('*.rcgu.o'):
        with path.open('rb') as f:
            if ELFFile(f).get_section_by_name('.text.'+code):
                hits.append(path)
    obj = one(hits)
    local = folder.parent/'local'
    require(one(local.glob('*.rcgu.o')).read_bytes()==obj.read_bytes(),'caller object')
    name = refs[0x31d][0]
    require(name==refs[0x330][0] and name.startswith('.text.') and 'ArcInner' in name,'drop')
    ar, _, ab = compare(local,name[6:],ARC,180)
    return dict(symbol=name, raw=ab.hex(), refs=ar)


def main(args):
    print('RE-009 #3910 Linux x86-64 node #115', SHA)
    folder = args.build/'body'
    links = xrefs()
    code, _ = probe.lookup(folder,'StoredCode$u20$as',True)
    raw, refs, first = place(folder,CODE,code)
    err, er, second = place(folder,ERR,refs[0x2c4][0])
    tables = data_check(folder,er,refs)
    print('error data', [r[-1] for r in tables['messages']])
    first['source_offset'], second['source_offset'] = 0,len(raw)
    wrapper, _ = probe.lookup(folder,'6decode17h',True)
    wr, _, wb = compare(folder,wrapper,WRAP,393)
    scan, _ = probe.lookup(folder,'10checkpoint17h',True)
    sb, sr, _, _ = function(folder,scan)
    require(sr[0x266]==('.text.'+wrapper,4,-4) and wr[0x47]==('.text.'+code,4,-4)
            and len(sb)==1934 and len(wr)==15,'scan and wrapper bindings')
    arc = cleanup(folder,code,refs)
    any_raw = function(folder,refs[0x19][0])[0]
    legacy = function(folder.parent/'revm',refs[0xff][0])[0]
    gaps = []
    for va, candidate, n in [(SCAN,sb,1934),(ANY,any_raw,2125),(LEGACY,legacy,1347)]:
        native = target(va)[1]
        require(len(candidate)==n!=len(native),'negative control')
        print('unplaced',hex(va),n,'vs',len(native))
        gaps.append(dict(start=hex(va),source=candidate.hex(),target_sha256=sha(native),size=len(native)))
    registry = prior.load_registry(ROOT)['windows']
    for entry in registry:
        for row in (first,second):
            if entry['target']=='node115' and row['start']<entry['end'] and entry['start']<row['end']:
                require(entry['id']==WINDOW_PREFIX+format(row['start'],'x'),'overlap '+entry['id'])
    held = {}
    for va in (WRAP,ANY,ARC):
        prior_row = one(w for w in registry if w['target']=='node115' and w['start']==va)
        require(prior_row['target_body_sha256']==sha(target(va)[1]),'prior hash')
        held[hex(va)] = prior_row['id']
    doc = dict(target_sha256=SHA,calls=links,data=tables,records=[first,second],
               prior=held,cleanup=arc,wrapper=dict(symbol=wrapper,raw=wb.hex(),refs=wr),unplaced=gaps)
    blob = raw+err
    for f,b in [('census.json',(json.dumps(doc,indent=2)+'\n').encode()),('bodies.bin',blob)]:
        if args.write:
            (HERE/f).write_bytes(b)
        require((HERE/f).read_bytes()==b,f)
    print('PASS placement, data, mutation and boundary controls.',sha(blob))
    if args.register:
        register_storage()


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+"/bodies.bin", prefix+"/census.json"
    windows = []
    for r in records:
        start, end = r['start'], r['end']
        label = ('Persisted contract Bytes deserializer and checked code construction' if start==CODE
                 else 'rmp-serde custom error for REVM bytecode decode failures')
        dep = None if start==CODE else 'vendored-crates'
        windows.append(dict(id=WINDOW_PREFIX+format(start, "x"), label=label,
                            component="storage", target="node115", dependency=dep,
                            start=start, end=end, evidence=c, target_body_sha256=r["target_sha256"],
                            source_kind="rustc 1.95.0 ThinLTO contract table probe",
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
    require(len(new) == 2, "registered rows")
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
