"""RE-009 #3910. Compare the compact account journal and the derive control."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
spec = importlib.util.spec_from_file_location('journal', HERE.parent/'RE-009-i3910-journal-frames/census.py')
journal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(journal)
from check import SHA, frame, one, prior, require, sha, word
from visitor import function, read

WINDOW_PREFIX = 'node115-storage-account-journal-'
CODE = 0x38dd130
probe = journal.probe
probe.SIZE.clear()
probe.SIZE.update({CODE:1438, 0x3d49a60:1925, 0x452a200:477, 0x3d40850:729,
                   0x465c560:374, 0x4661d50:352, 0x4652d10:458, 0x46ef580:322,
                   0x46705e0:710, 0x38f6c90:206, 0x14c37f0:171, 0x43bd910:142,
                   0x14cac50:142, 0x5c54800:121})
dyn, md, target = probe.dyn, probe.md, probe.target
GOT = {**journal.GOT, 0x64e0b08:('Error6syntax',0x5c54800)}
FIELDS = {0x465c560:564, 0x4661d50:675, 0x4652d10:860}
DIRECT = {**journal.DIRECT, **{v:'SerializeMap15serialize_entry' for v in FIELDS}}
ORDER = [0x64df480,0x3d40850,0x64df4a0,0x64df4a0,0x452020,0x4537f0,
         0x7a03fb,0x465c560,0x38f6c90,0x64df4a0,0x7a0454,0x4661d50,
         0x64e0b08,0x7a145c,0x4652d10,0x14c37f0]+[0x43bd910]*7+[
         0x14cac50,0x64df498,0x64df4a0,0x63f0a50]
EMPTY = bytes.fromhex('c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470')
LITERALS = {0x452020:EMPTY[16:],0x4537f0:EMPTY[:16],0x7a03fb:b'b',0x7a0454:b'n',0x7a145c:b'c'}


def literal(folder, name, symbol, dest):
    # LCPI local symbols have zero size. Read the width of the vector operand
    # within the defining object. Field names are one-byte sections.
    expected = LITERALS[dest]
    payloads = []
    for path in folder.glob('*.rcgu.o'):
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            if not elf.get_section_by_name('.text.'+name):
                continue
            if len(expected)==16:
                entry = one(elf.get_section_by_name('.symtab').get_symbol_by_name(symbol))
                sec = elf.get_section(entry['st_shndx'])
                require(sec.name=='.rodata.cst16','constant pool')
                off = entry['st_value']
                data = sec.data()[off:off+16]
            else:
                data = elf.get_section_by_name(symbol).data()
            payloads.append(data)
    require(one(payloads)==read(dest,len(expected))==expected,'literal')
    return expected.hex()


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
    require(len(lsda)==48 and lsda==read(addr,len(lsda))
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
    for (off,(sym,kind,add)),dest in zip(sorted(refs.items()),ORDER,strict=True):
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
            op = 'pcmpeqb' if len(LITERALS[dest])==16 else 'lea'
            require(kind==2 and inst.mnemonic==op and 'rip' in inst.op_str,'PC32')
            extra['literal'] = literal(folder,name,sym,dest)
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
    require(hits==[start],'duplicate')
    return raw,refs,record


def support(folder,refs):
    helpers = {}
    require(refs[1103][0]!=refs[1336][0],'reserve identities')
    for key,dest,child in [(1103,0x43bd910,0x43bd550),(1336,0x14cac50,0x14cab60)]:
        helpers[hex(dest)] = journal.check_child(folder,'unlikely.'+refs[key][0],dest,
                                                  [0x64df498,child,0x64df498])
    for dest,k in {**FIELDS,0x3d40850:89,0x38f6c90:602,0x14c37f0:1060}.items():
        name = refs[k][0].removeprefix('.text.')
        raw,fields,fde,ls = function(folder,name)
        require(len(raw)==word(fde,12)!=probe.SIZE[dest],'helper size')
        if dest in FIELDS:
            role = {564:'ruint',675:'itoa',860:'const_hex'}[k]
            require(any(role in s for s,_,_ in fields.values()),'field helper')
        print('Unmatched',hex(dest),len(raw),'vs',probe.SIZE[dest])
        helpers[hex(dest)] = dict(symbol=name,raw=raw.hex(),fields=fields,fde=fde.hex(),lsda=ls.hex())
    return helpers


def main(args):
    print('RE-009 #3910 Linux x86-64 node #115',SHA)
    links = []
    for start,pc,dest in [(0x3d49a60,0x3d49dbb,0x452a200),(0x452a200,0x452a33c,CODE),
                          (CODE,0x38dd553,0x14c37f0),(0x4661d50,0x4661dd0,0x46ef580)]:
        body = target(start)[1]
        ins = list(md.disasm(body,start))
        call = one(i for i in ins if i.address==pc)
        require(sum(i.size for i in ins)==len(body) and call.bytes[0]==232 and
                pc+5+word(call.bytes,1)==dest,'call')
        links.append([hex(start),hex(pc),call.bytes.hex(),hex(dest)])
    require(read(0x7d9d8e,200)==b''.join(b'%02d'%i for i in range(100)), 'decimal pairs')
    require(0x46ef5a9+word(read(0x46ef5a2,7),3)==0x7d9d8e,'pair xref')
    print('Calls', links)
    folder = args.build/'direct'
    name,_ = probe.lookup(folder,'frame5frame17h',True)
    raw,refs,r = place(folder,CODE,name)
    helpers = support(folder,refs)
    alt = args.build/'derived'
    sym,_ = probe.lookup(alt,'frame5frame17h',True)
    negative,nr,nf,nl = function(alt,sym)
    require(len(negative)==word(nf,12)==1439,'derived control')
    print('Derived control',len(negative),'vs',len(raw))
    held = {}
    for w in prior.load_registry(ROOT)['windows']:
        if w['target']!='node115':
            continue
        if w['start']<CODE+len(raw) and CODE<w['end']:
            require(w['id']==WINDOW_PREFIX+format(CODE,'x'),'overlap '+w['id'])
        va = w['start']
        if va in probe.SIZE and va!=CODE:
            require(w['target_body_sha256']==sha(target(va)[1]),'helper extent')
            held[hex(va)] = w['id']
    require(set(held)=={hex(v) for v in probe.SIZE if v!=CODE},'support')
    doc = dict(target_sha256=SHA,links=links,records=[r],helpers=helpers,prior=dict(sorted(held.items())),
               derived_control=dict(raw=negative.hex(),fields=nr,fde=nf.hex(),lsda=nl.hex()))
    for file,b in [('census.json',(json.dumps(doc,indent=2)+'\n').encode()),('bodies.bin',raw)]:
        if args.write:
            (HERE/file).write_bytes(b)
        require((HERE/file).read_bytes()==b,file)
    print('PASS unique, 1438 flips, 27 redirected fields, shift, truncation, CFI, personality and LSDA',sha(raw))
    if args.register:
        register_storage()


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+"/bodies.bin", prefix+"/census.json"
    windows = []
    for r in records:
        start, end = r['start'], r['end']
        label = 'Compact account journal JSON framing and record handoff'
        windows.append(dict(id=WINDOW_PREFIX+format(start, "x"), label=label,
                            component="storage", target="node115",
                            start=start, end=end, evidence=c, target_body_sha256=r["target_sha256"],
                            source_kind="rustc 1.95.0 ThinLTO journal framer",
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
