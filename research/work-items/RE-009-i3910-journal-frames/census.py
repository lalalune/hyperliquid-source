"""RE-009 #3910. Slot and contract journal framing and the distinct reserve calls."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
spec = importlib.util.spec_from_file_location('rayon_probe', ROOT/'research/work-items/RE-009-i3910-checkpoint-rayon/census.py')
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
from check import SHA, frame, one, prior, require, sha, word
from visitor import function, read

WINDOW_PREFIX = 'node115-storage-journal-frame-'
CODE, EC = 0x38dcca0, 0x38dc850
probe.SIZE.clear()
probe.SIZE.update({EC:1101,0x3d48af0:1916,0x452a3e0:477,0x3d3f240:239,
                   0x4592490:387,0x43cd0e0:421})
probe.SIZE.update({CODE:1156,0x3d49270:2021,0x452a5c0:477,0x43be570:428,0x3d40850:729,
                   0x46705e0:710,0x38f6c90:206,0x14c37f0:171,0x43bd910:142,0x14cac50:142,
                   0x41c8fd0:102,0x41c8d50:308,0x41c6d10:19,0x430b290:25,
                   0x1680500:448,0x1680c30:82,0x5c54780:120})
dyn, md, target = probe.dyn, probe.md, probe.target
GOT = {**probe.GOT, 0x64df498:('handle_error',0x141e264), 0x64df6f0:('fmt5write',0x1680500),
       0x64df6a0:('unwrap_failed',0x1680c30), 0x64e13c8:('Error2io',0x5c54780)}
DIRECT = {0x3d40850:'frame..Key', 0x46705e0:'format_escaped_str', 0x38f6c90:'io..error..Error',
          0x14c37f0:'frame5write', 0x43bd910:'do_reserve_and_handle',
          0x14cac50:'do_reserve_and_handle',0x63f0a50:'_Unwind_Resume'}
ORDER = {CODE:[0x64df480,0x3d40850,0x64df4a0,0x43be570,0x6482608,0x7cb39e,0x64df6f0,
               0x46705e0,0x6482608,0x7cb39e,0x64df6f0,0x46705e0,0x64df4a0,0x38f6c90,
               0x64df4a0,0x14c37f0,0x7cb371,0x6487728,0x64879d0,0x64df6a0,0x43bd910,
               0x64e13c8,0x43bd910,0x43bd910,0x43bd910,0x43bd910,0x64e13c8,0x43bd910,
               0x14cac50,0x64df498,0x64df4a0,0x63f0a50]}


DIRECT.update({0x3d3f240:'frame..key..Key',0x4592490:'encode_inner'})
ORDER[EC] = [0x64df480,0x3d3f240,0x648c7d0,0x4592490,0x46705e0,0x64df4a0,0x64df4a0,
             0x64df4a0,0x38f6c90,0x64df4a0,0x14c37f0,0x43bd910,0x43bd910,0x43bd910,
             0x43cd0e0,0x44330b,0x648c7f8,0x64df6b8,0x64e13c8,0x43bd910,0x14cac50,
             0x64df498,0x64df4a0,0x64df4c0,0x64df4a0,0x63f0a50]
spec = importlib.util.spec_from_file_location('encoder', ROOT/'research/work-items/RE-009-i3910-contract-encoder/census.py')
encoder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(encoder)
obj_data = encoder.obj_data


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
    require(len(lsda)=={CODE:40,EC:88}[start] and lsda==read(addr,len(lsda))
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
                    {0x43be570:'LowerHex',0x43cd0e0:'Debug3fmt'}.get(dest,'anon.') in sym,'PC32')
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


def check_child(folder, name, dest, order):
    raw, refs, _, _ = function(folder,name)
    placed = bytearray(raw)
    for (off,(sym,t,a)),address in zip(sorted(refs.items()),order,strict=True):
        require(t in (2,4,9) and a==-4 and raw[off:off+4]==bytes(4),'helper fields')
        struct.pack_into('<i',placed,off,address-4-dest-off)
    require(placed==target(dest)[1],'helper '+hex(dest))
    print('Placed helper',hex(dest),len(raw),'bytes')
    return dict(symbol=name,raw=raw.hex(),fields=refs,bindings=list(map(hex,order)))


def referents(folder, refs):
    tables, helpers = {}, {}
    for k,addr in [(214,0x7cb39e),(752,0x7cb371)]:
        buf, fields = obj_data(folder,refs[k][0])
        require(not fields and buf==read(addr,len(buf)) and len(buf)==(6 if k==214 else 43),'literal')
        tables[hex(addr)] = buf.hex()
    loc, pathref = obj_data(folder,refs[766][0])
    path, _ = obj_data(folder,pathref[0])
    native = read(0x64879d0,24)
    ptr = dyn[0x64879d0]
    require(ptr[0]=='relative' and word(native,8)==64 and loc[16:]==native[16:]==struct.pack('<II',48,10)
            and read(ptr[1],64).endswith(b'z_vendor/ruint/src/support/serde.rs')
            and path[:word(loc,8)].endswith(b'ruint-1.21.1/src/support/serde.rs'),'location')
    tables['location'] = dict(native=native.hex(),source_coordinates=loc[16:].hex(),
                              path_sha256=sha(read(ptr[1],64)))
    vtables = {
        207:(0x6482608,[(0x41c8fd0,'write_str',[0x64df508,0x64822d0,0x64df520,0x64822e8,0x64df520]),
                       (0x41c8d50,'write_char',[0x64822a0,0x64df520,0x64822b8,0x64df520,0x4125710]),
                       (0x41c6d10,'write_fmt',[0x6482608,0x64df6f0])]),
        759:(0x6487728,[(0x430b290,'Debug3fmt',[0x7ca268])])}
    for k,(addr,methods) in vtables.items():
        buf, slots = obj_data(folder,refs[k][0])
        require(buf==read(addr,len(buf)) and len(buf)==24+len(methods)*8 and
                sorted(slots)==list(range(24,len(buf),8)),'table layout')
        tables[hex(addr)] = dict(raw=buf.hex(),fields=slots)
        for i,(dest,label,order) in enumerate(methods):
            sym = slots[24+8*i]
            require(dyn[addr+24+8*i]==('relative',dest) and label in sym,'vtable slot')
            helpers[hex(dest)] = check_child(folder,sym,dest,order)
    return tables,helpers


def support(folder, refs, va):
    helpers = {}
    if va==CODE:
        reserve, lf, esc = 808,1054,269
        gaps = [(94,0x3d40850),(195,0x43be570),(624,0x38f6c90),(733,0x14c37f0)]
    else:
        reserve, lf, esc = 710,939,383
        gaps = [(85,0x3d3f240),(355,0x4592490),(513,0x38f6c90),(667,0x14c37f0),(802,0x43cd0e0)]
    require(refs[reserve][0]!=refs[lf][0],'reserve identities')
    for key,dest,child in [(reserve,0x43bd910,0x43bd550),(lf,0x14cac50,0x14cab60)]:
        sym = 'unlikely.'+refs[key][0]
        helpers[hex(dest)] = check_child(folder,sym,dest,[0x64df498,child,0x64df498])
    helpers['0x46705e0'] = check_child(folder,refs[esc][0],0x46705e0,
        [0x64e13d8,0x64e13e0,0x64df508,0x64e13d8,0x64e13e0,0x43bd910,0x43bd910,
         0x64e13e0,0x43bd910,0x64df508,0x43bd910,0x43bd910,0x43bd910])
    for k,dest in gaps:
        name = refs[k][0].removeprefix('.text.')
        raw,fields,fde,ls = function(folder,name)
        require(len(raw)==word(fde,12)!=probe.SIZE[dest],'helper size')
        print('Unmatched',hex(dest),len(raw),'vs',probe.SIZE[dest])
        helpers[hex(dest)] = dict(symbol=name,raw=raw.hex(),fields=fields,fde=fde.hex(),lsda=ls.hex())
    return helpers


def main(args):
    print('RE-009 #3910 Linux x86-64 node #115',SHA)
    links = []
    for start,pc,dest in [(0x3d49270,0x3d49660,0x452a5c0),(0x452a5c0,0x452a6fc,CODE),
                           (CODE,0x38dcf7c,0x14c37f0),(0x3d48af0,0x3d48e40,0x452a3e0),
                           (0x452a3e0,0x452a51c,EC),(EC,0x38dcaea,0x14c37f0)]:
        body = target(start)[1]
        ins = list(md.disasm(body,start))
        call = one(i for i in ins if i.address==pc)
        require(sum(i.size for i in ins)==len(body) and call.bytes[0]==232 and
                pc+5+word(call.bytes,1)==dest,'call')
        links.append([hex(start),hex(pc),call.bytes.hex(),hex(dest)])
    print('Calls',links)
    folder = args.build/'slot'
    name,_ = probe.lookup(folder,'frame5frame17h',True)
    raw,refs,r = place(folder,CODE,name)
    tables,helpers = referents(folder,refs)
    alt = args.build/'tuple'
    sym,_ = probe.lookup(alt,'frame5frame17h',True)
    negative,nr,nf,nl = function(alt,sym)
    require(len(negative)==word(nf,12)==1159,'tuple control')
    print('Tuple control',len(negative),'vs',len(raw))
    helpers.update(support(folder,refs,CODE))
    folder = args.build/'contract'
    name,_ = probe.lookup(folder,'frame5frame17h',True)
    other,cr,second = place(folder,EC,name)
    second['source_offset'] = len(raw)
    raw += other
    tables['static_bytes'] = encoder.static_table(folder,cr[338][0])
    tables['bounds'] = encoder.panic_data(folder,{354:cr[829],361:cr[836]})
    methods = support(folder,cr,EC)
    registry = prior.load_registry(ROOT)['windows']
    held = {}
    for w in registry:
        if w['target']!='node115':
            continue
        for start in (CODE,EC):
            if w['start']<start+probe.SIZE[start] and start<w['end']:
                require(w['id']==WINDOW_PREFIX+format(start,'x'),'overlap '+w['id'])
        if w['start'] in probe.SIZE and w['start'] not in (CODE,EC,0x3d48af0):
            va = w['start']
            require(w['target_body_sha256']==sha(target(va)[1]),'helper extent')
            held[hex(va)] = w['id']
    require(set(held)=={hex(v) for v in probe.SIZE if v not in (CODE,EC,0x3d48af0)},'support')
    doc = dict(target_sha256=SHA,links=links,records=[r,second],slot=helpers,contract=methods,prior=held,
               data=tables,tuple_control=dict(raw=negative.hex(),fields=nr,fde=nf.hex(),lsda=nl.hex()))
    for file,b in [('census.json',(json.dumps(doc,indent=2)+'\n').encode()),('bodies.bin',raw)]:
        if args.write:
            (HERE/file).write_bytes(b)
        require((HERE/file).read_bytes()==b,file)
    print('PASS unique, 2257 flips, 58 redirected fields, shift, truncation, CFI, personality and LSDA',sha(raw))
    if args.register:
        register_storage()


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+"/bodies.bin", prefix+"/census.json"
    windows = []
    for r in records:
        start, end = r['start'], r['end']
        label = ('Slot' if start==CODE else 'Contract')+' journal JSON framing and record handoff'
        dep = None
        windows.append(dict(id=WINDOW_PREFIX+format(start, "x"), label=label,
                            component="storage", target="node115", dependency=dep,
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
