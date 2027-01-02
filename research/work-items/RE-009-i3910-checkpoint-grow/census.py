"""RE-009 #3910. Follow checkpoint growth through the 2064-byte specialization."""
import argparse
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT/'research/work-items/RE-009-i3910-archive-tx-placement'))
from check import SHA, addresses, frame, one, prior, require, sha, word
from visitor import data, function, read, rows, secs

WINDOW_PREFIX = 'node115-storage-checkpoint-grow-'
GROW, FINISH = 0x43bd320, 0x43bd550
SIZE = {GROW:99, FINISH:233, 0x3ebe950:790, 0x3ebe630:790, 0x3ec15a0:790}
FIELDS = {
    GROW: {53:(4,'finish_grow',FINISH,FINISH),95:(9,'handle_error',0x64df498,0x141e264)},
    FINISH: {111:(9,'_rjem_rallocx',0x64df580,0x635a790),125:(9,'_rjem_realloc',0x64df588,0x635a7a0),
             168:(9,'_rjem_mallocx',0x64df590,0x63577f0),179:(9,'_rjem_malloc',0x64df480,0x6355830)},
}
md = Cs(CS_ARCH_X86, CS_MODE_64)
dyn, resume = addresses(data, secs)
frames = {f['start']: f['fde'] for f in rows}


def target(start):
    pos = frames[start]
    fde = read(pos, 4+word(read(pos, 4), 0))
    n = SIZE[start]
    text = secs['.text']
    require(text['address'] <= start and start+n <= text['address']+text['size'], 'section')
    require(pos+8+word(fde, 8) == start and word(fde, 12) == n, 'FDE')
    return fde, read(start, n)


def calls():
    out = []
    for start, offset in [(0x3ebe950,0xc5), (0x3ebe630,0xcc), (0x3ec15a0,0xc9)]:
        _, body = target(start)
        ins = list(md.disasm(body,start))
        require(sum(i.size for i in ins)==790,'worker decode')
        c = one(i for i in ins if i.address==start+offset-2)
        slot = c.address+6+word(c.bytes,2)
        require(c.bytes[:2]==bytes.fromhex('ff15') and slot==0x64e8c78
                and dyn[slot]==('relative',GROW),'growth call')
        out.append([hex(c.address),c.bytes.hex(),hex(slot),hex(GROW)])
    return out


def symbols(folder):
    with one(sorted(folder.glob('*.o'))).open('rb') as stream:
        obj = ELFFile(stream)
        tab = obj.get_section_by_name('.symtab')
        sections = {}
        for sym in tab.iter_symbols():
            if sym['st_info']['type']!='STT_FUNC' or not isinstance(sym['st_shndx'],int):
                continue
            sec = obj.get_section(sym['st_shndx'])
            if '6append17h' in sym.name or '8grow_one17h' in sym.name or '11finish_grow17h' in sym.name:
                require(sym['st_size']==sec.data_size and sym['st_value']==0,'STT_FUNC')
                sections[sec.name] = sec.data()
        eh = obj.get_section_by_name('.eh_frame').data()
    caller = one(s for s in sections if '6append17h' in s)
    raw, refs, _, _ = function(folder,caller[6:])
    grow, kind, add = refs[59]
    require(raw[58]==232 and (kind,add)==(4,-4) and '8grow_one17h' in grow,'append edge')
    finish = one(s for s in sections if '11finish_grow17h' in s)
    controls = {s:b.hex() for s,b in sections.items() if '8grow_one17h' in s and s!=grow}
    require(len(controls)==2 and all(len(x)==200 for x in controls.values()),'wrong layouts')
    return {GROW:grow,FINISH:finish}, eh, dict(caller=caller,raw=raw.hex(),refs=refs,controls=controls)


def compare(folder, names, eh, start):
    section = names[start]
    require(section.startswith('.text.unlikely.'),'cold section')
    raw, refs, src, ls = function(folder,section[6:])
    native, body = target(start)
    require(len(raw)==len(body) and refs.keys()==FIELDS[start].keys(),'extent and RELA')
    pos = frames[start]
    cie = pos+4-word(native,4)
    tc = read(cie,word(read(cie,4),0)+4)
    oc = frame(eh,eh.index(src)+4-word(src,4))
    require(tc==oc and tc[9:12]==b'zR\0' and not ls and src[16]==0 and
            src[:4]+src[12:]==native[:4]+native[12:],'CIE and CFI')
    record = dict(fde=hex(pos),source_fde=src.hex(),target_fde=native.hex(),cie=hex(cie),cie_hex=tc.hex())
    expected = bytearray(raw)
    relocs, mask = [], set()
    count = len(refs)
    for off,(symbol,kind,add) in sorted(refs.items()):
        typ,key,dest,child = FIELDS[start][off]
        require(kind==typ and key in symbol and add==-4 and raw[off:off+4]==bytes(4),'field')
        if kind==4:
            require(symbol==names[FINISH] and raw[off-1]==232,'direct finish')
        else:
            require(dyn[dest]==('relative',child) and raw[off-2:off]==bytes.fromhex('ff15'),'GOT')
        mask.update(range(off,off+4))
        struct.pack_into('<i',expected,off,dest+add-start-off)
        relocs.append(dict(offset=off,symbol=symbol,type=kind,width=4,addend=add,
                           destination=hex(dest),child=hex(child)))
    require(len(mask) == count*4 and expected == body, 'placement')
    require(expected != read(start+1, len(raw)) and expected[:-1] != body, 'boundaries')
    bad = bytearray(expected)
    for i in range(len(bad)):
        bad[i] ^= 1
        require(bad != body, 'bit flip')
        bad[i] ^= 1
    for i in refs:
        bad = expected.copy()
        struct.pack_into('<i', bad, i, word(bad, i)+1)
        require(bad != body, 'destination shift')
    equal = sum(a == b for a,b in zip(raw, body))
    print(folder.name, hex(start), 'raw', equal, '/', len(body), 'unmasked', len(body)-len(mask),
          'fields', len(refs), 'LSDA', len(ls), 'FDE', record['fde'])
    record.update(start=start, end=start+len(body), symbol=section, build=folder.name,
                  raw_equal=equal, target_sha256=sha(body), source_body_sha256=sha(raw),
                  relocations=relocs)
    return raw, record


def main(args):
    print('RE-009 #3910 Linux x86-64 node #115', SHA)
    folder = args.build/'body'
    names,eh,controls = symbols(folder)
    blob, record = compare(folder,names,eh,GROW)
    child, helper = compare(folder,names,eh,FINISH)
    record['source_offset'] = 0
    registry = prior.load_registry(ROOT)['windows']
    for w in registry:
        if w['target']=='node115' and GROW<w['end'] and w['start']<GROW+99:
            require(w['id']==WINDOW_PREFIX+format(GROW,'x'),'overlap '+w['id'])
    held = one(w for w in registry if w['target']=='node115' and w['start']==FINISH)
    require(held['end']==FINISH+233 and held['target_body_sha256']==helper['target_sha256'],'prior')
    doc = dict(target_sha256=SHA,calls=calls(),probe=controls,records=[record],
               shared=dict(prior=held['id'],raw=child.hex(),**helper))
    print('workers',doc['calls'])
    for file, content in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if args.write:
            (HERE/file).write_bytes(content)
        require((HERE/file).read_bytes() == content, file)
    print('PASS mutation, destination and boundary controls.', sha(blob))
    if args.register:
        register_storage()


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+"/bodies.bin", prefix+"/census.json"
    windows = []
    for r in records:
        start, end = r['start'], r['end']
        label = 'Checkpoint summary RawVec grow_one (2064 bytes, alignment 8)'
        dep = 'rust-alloc'
        windows.append(dict(id=WINDOW_PREFIX+format(start, "x"), label=label,
                            component="storage", target="node115", dependency=dep,
                            start=start, end=end, evidence=c, target_body_sha256=r["target_sha256"],
                            source_kind="rustc 1.95.0 ThinLTO checkpoint summary growth",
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
    require(len(new) == 1, "registered rows")
    storage["windows"].extend(new)
    doc["windows"] = [w for w in doc["windows"] if w not in new]
    shard.write_text(json.dumps(storage, separators=(",", ":"))+"\n")
    fmt = dict(indent=2) if old.startswith(b"{\n") else dict(separators=(",", ":"))
    index.write_text(json.dumps(doc, ensure_ascii=False, **fmt)+"\n")


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('build', type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    main(ap.parse_args())
