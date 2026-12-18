"""RE-009 #3910. Checkpoint final folds and their three distinct placements."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent/'RE-009-i3910-checkpoint-rows'))
from check_rows import cleanup, walk
from census import (SHA, LANES, dyn, resume, frame, frames, function, lookup, md,
                    prior, read, require, sha, target, trace, word)

WINDOW_PREFIX = 'node115-storage-checkpoint-fold-'
MEMCPY, FREE = 0x64df508, 0x64df4a0


def unwind(va, eh, src, ls, native, code):
    pos = frames[va]
    cie = pos+4-word(native, 4)
    tc = read(cie, 4+word(read(cie, 4), 0))
    oc = frame(eh, eh.index(src)+4-word(src, 4))
    personality = cie+19+word(tc, 19)
    require(tc[:19]+bytes(4)+tc[23:] == oc and tc[9:14] == b'zPLR\0' and
            dyn[personality] == ('relative', 0x5cad7b0), 'CIE')
    require(len(src) == len(native) == 92 and src[12:17] == native[12:17] and
            src[16] == 4 and src[21:] == native[21:], 'CFI')
    addr = pos+17+word(native, 17)
    require(len(ls) == 16 and read(addr, 16) == ls != read(addr+1, 16), 'LSDA')
    sites = cleanup(ls, code, False)
    require(sites == [[137, 18, 592], [155, 484, 0]], 'landing')
    print('FDE', hex(pos), 'CFI equal, LSDA', hex(addr), 'regions', sites)
    return dict(fde=hex(pos), source_fde=src.hex(), target_fde=native.hex(),
                cie=hex(cie), source_cie=oc.hex(), target_cie=tc.hex(),
                personality_slot=hex(personality), lsda=hex(addr), table=ls.hex(), regions=sites)


def control(folder):
    name, _ = lookup(folder, '5apply17h', True)
    raw, refs, fde, ls = function(folder, name)
    require(len(raw) == word(fde, 12) == 588, 'borrow control')
    calls = [i.address for i in md.disasm(raw, 0) if i.mnemonic == 'call' and i.op_str == 'r14']
    require(calls == [251,270,460], 'borrowed loop copies')
    print('borrowed', len(raw), 'vs 639')
    return dict(symbol=name, raw=raw.hex(), source_fde=fde.hex(), lsda=ls.hex(),
                r14_calls=calls, fields=[[k,s.split('.llvm.')[0],m,a]
                                       for k,(s,m,a) in sorted(refs.items())])


def check(folder, lane, registry):
    scan, va, extend, bridge, consume, worker, _ = LANES[lane]
    name, eh = lookup(folder, '5apply17h', True)
    raw, refs, sf, ls = function(folder, name)
    tf, t = target(va)
    size = len(t)
    require(len(raw) == size == 639 and len(refs) == 7 and resume == 0x63f0a50, 'extent')
    info = unwind(va, eh, sf, ls, tf, t)
    require(dyn[MEMCPY] == ('glob','memcpy') and dyn[FREE] == ('relative',0x635de30), 'GOT')
    operations = walk(t, va, False)
    require(operations['calls'] == [[150,extend],[204,MEMCPY],[539,MEMCPY],
                                    [568,FREE],[625,FREE],[634,resume]], 'calls')
    code = list(md.disasm(raw, 0))
    require(len(code) == 129 and sum(i.size for i in code) == size, 'decode')
    edges = [[i.address,i.mnemonic,int(i.op_str,16)] for i in code if i.mnemonic.startswith('j')]
    require(all(dst in {i.address for i in code} for _,_,dst in edges), 'branch boundary')
    ends = {i.address+i.size-4:i for i in code}
    fields, mask, placed = [], set(), bytearray(raw)
    order = [extend,MEMCPY,MEMCPY,MEMCPY,FREE,FREE,resume]
    labels = {extend:'10par_extend17h',MEMCPY:'memcpy',FREE:'sdallocx',resume:'_Unwind_Resume'}
    for (k,(symbol,kind,add)), dest in zip(sorted(refs.items()), order, strict=True):
        i = ends[k]
        require(add == -4 and raw[k:k+4] == bytes(4) and labels[dest] in symbol, 'RELA operand')
        if dest in (MEMCPY,FREE):
            require(kind == 9 and 'rip' in i.op_str and
                    i.mnemonic == ('mov' if k == 236 else 'call'), 'GOTPCREL')
        else:
            require(kind == 4 and i.bytes[0] == 232, 'PLT32')
        mask.update(range(k,k+4))
        struct.pack_into('<i',placed,k,dest+add-va-k)
        fields.append(dict(offset=k,width=4,type=kind,addend=add,symbol=symbol.split('.llvm.')[0],
                           destination=hex(dest),binding=dyn.get(dest)))
    require(placed == t and placed != read(va+1,size) and placed[:-1] != t, 'placement')
    for j in range(size):
        placed[j] ^= 1
        require(placed != t, 'mutation')
        placed[j] ^= 1
    for k in refs:
        bad = placed.copy()
        struct.pack_into('<i',bad,k,word(placed,k)+1)
        require(bad != t, 'binding shift')
    diff = [i for i in range(size) if t[i] != raw[i]]
    require(len(mask) == 28 and set(diff) <= mask, 'unmasked')
    peers = {}
    for peer in (scan,extend,bridge,0x635de30):
        w = registry[peer]
        require(sha(read(peer,w['end']-peer)) == w['target_body_sha256'], 'peer hash')
        peers[hex(peer)] = w['id']
    local = {}
    for key, peer in [('10par_extend',extend),('6helper',bridge),('12consume_iter',consume),
                      ('9in_worker',worker)]:
        helper, _ = lookup(folder,key+'17h',True)
        body, rel, fde, _ = function(folder,helper)
        native = word(read(frames[peer],16),12)
        require(word(fde,12) == len(body), 'peer FDE')
        same = None
        if len(body) == native:
            excluded = {j for k in rel for j in range(k,k+4)}
            same = sum(x!=y and j not in excluded
                       for j,(x,y) in enumerate(zip(body,read(peer,native))))
        local[key] = dict(target=hex(peer),target_size=native,source_size=len(body),
                          sha256=sha(body),differences_outside_four_byte_fields=same)
    print(lane,hex(va),size,'raw',size-len(diff),'unmasked',size-len(mask),'fields',len(refs))
    return raw, dict(start=va,end=va+size,lane=lane,symbol=name,source_offset=0,
                     target_sha256=sha(t),source_body_sha256=sha(raw),raw_equal=size-len(diff),
                     differences=diff,unmasked=size-len(mask),relocations=fields,operations=operations,
                     branches=edges,unwind=info,peers=peers,local_helpers=local,xrefs=trace(LANES[lane]))


def main(args):
    print('RE-009 #3910 Linux x86-64 node #115', SHA)
    registry = {w['start']:w for w in prior.load_registry(ROOT)['windows'] if w['target']=='node115'}
    records, bodies = [], set()
    for lane in LANES:
        raw, result = check(args.build/(lane+'-owned'),lane,registry)
        result['control'] = control(args.build/(lane+'-borrowed'))
        for va,w in registry.items():
            if result['start'] < w['end'] and va < result['end']:
                require(w['id'] == WINDOW_PREFIX+format(result['start'],'x'), 'overlap '+w['id'])
        records.append(result)
        bodies.add(raw)
    require(len(bodies) == 1 and len({r['target_sha256'] for r in records}) == 3, 'twins')
    blob, = bodies
    mask = {k for r in records for f in r['relocations'] for k in range(f['offset'],f['offset']+4)}
    hits = []
    require(len(mask) == 28, 'shared mask')
    for va,p in frames.items():
        if word(read(p,16),12) == len(blob):
            body = read(va,len(blob))
            if all(x == y or k in mask for k,(x,y) in enumerate(zip(blob,body))):
                hits.append(va)
    require(sorted(hits) == sorted(r['start'] for r in records), 'other placements')
    print('one object body, indexed FDE hits', [hex(v) for v in sorted(hits)])
    doc = dict(target_sha256=SHA,records=records)
    for file, content in [('census.json',(json.dumps(doc,indent=2)+'\n').encode()),('bodies.bin',blob)]:
        if args.write:
            (HERE/file).write_bytes(content)
        require((HERE/file).read_bytes() == content,file)
    print('PASS boundaries, byte and binding mutations',sha(blob))
    if args.register:
        register_storage()


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+'/bodies.bin', prefix+'/census.json'
    windows = []
    for k, r in enumerate(records):
        start = r['start']
        label = r['lane'].title()+' checkpoint final LtHash batch fold'
        windows.append(dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='storage', target='node115',
            start=start, end=r['end'], label=label, target_body_sha256=r['target_sha256'],
            evidence=c, source_kind='first-party clean-room rebuild',
            boundary_basis='ELF FDE, Rust STT_FUNC, LtHash call, CFI and LSDA',
            source=dict(path=b, encoding='binary', offset=r['source_offset'],
                        length=r['end']-start, body_sha256=r['source_body_sha256']),
            relocations=dict(path=c, pointer=['records', k, 'relocations'])))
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
    shard.write_text(json.dumps(storage, separators=(",", ":"))+"\n")
    fmt = dict(indent=2) if old.startswith(b"{\n") else dict(separators=(",", ":"))
    index.write_text(json.dumps(doc, ensure_ascii=False, **fmt)+"\n")


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('build', type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    main(ap.parse_args())
