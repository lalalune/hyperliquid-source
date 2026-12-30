"""RE-009 #3910. Whole checkpoint scans from generic Rust row folds."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent/'RE-009-i3910-slot-checkpoint'))
from check_scan import ROLES, regions
from census import (SHA, LANES, dyn, resume, frame, frames, function, lookup, md, one,
                    prior, read, require, sha, target, trace, word)

WINDOW_PREFIX = 'node115-storage-checkpoint-scan-'
# Caller, decode wrapper, grow slot, grow target, RELA count, LSDA length, branches
CONFIG = {
    'slot': (0x3c282bf, 0x3d48180, 0x64e9698, 0x43bc980, 34, 64, 29),
    'account': (0x3c27fdf, 0x3d48330, 0x64e96a0, 0x43bbdb0, 33, 76, 30),
    'contract': (0x3c2859f, 0x3d484f0, 0x64e96a8, 0x43bbc60, 43, 124, 52),
}
LOCATION = 0x64938a8


def unwind(va, eh, src, ls, native, code, n):
    pos = frames[va]
    cie = pos+4-word(native, 4)
    tc = read(cie, 4+word(read(cie, 4), 0))
    oc = frame(eh, eh.index(src)+4-word(src, 4))
    personality = cie+19+word(tc, 19)
    require(tc[:19]+bytes(4)+tc[23:] == oc and tc[9:14] == b'zPLR\0' and
            dyn[personality] == ('relative', 0x5cad7b0), 'CIE')
    pad = len(src)-len(native)
    require(pad in (0, 4) and src[12:17] == native[12:17] and src[16] == 4 and
            src[21:] == native[21:]+bytes(pad), 'CFI')
    addr = pos+17+word(native, 17)
    require(len(ls) == n and read(addr, n) == ls != read(addr+1, n), 'LSDA')
    sites = regions(ls, code, word(src, 12))
    print('FDE', hex(pos), 'padding', pad, 'LSDA', hex(addr), n, 'regions', len(sites))
    return dict(fde=hex(pos), source_fde=src.hex(), target_fde=native.hex(),
                cie=hex(cie), source_cie=oc.hex(), target_cie=tc.hex(),
                personality_slot=hex(personality), lsda=hex(addr), table=ls.hex(), regions=sites)


def helper(folder, symbol, dest):
    name = symbol.removeprefix('.text.')
    raw, refs, fde, ls = function(folder, name)
    p = frames[dest]
    tf = read(p, 4+word(read(p, 4), 0))
    size = word(tf, 12)
    require(p+8+word(tf, 8) == dest and word(fde, 12) == len(raw), 'helper FDE')
    result = dict(symbol=name.split('.llvm.')[0], start=hex(dest), size=size,
                  source=raw.hex(), fde=fde.hex(), lsda=ls.hex(),
                  fields=[[k,s.split('.llvm.')[0],m,a] for k,(s,m,a) in sorted(refs.items())])
    if len(raw) != size:
        require((size, len(raw)) in ((639,240), (639,586), (93,58)), 'extent control')
        print(hex(dest), 'unmatched', len(raw), 'vs', size)
        return result
    t = read(dest, size)
    mask = set()
    for k, (_, kind, add) in refs.items():
        require(kind in (2,4,9) and add == -4 and raw[k:k+4] == bytes(4), 'helper field')
        mask.update(range(k,k+4))
    require(len(mask) == 4*len(refs) and all(i in mask or x == t[i] for i,x in enumerate(raw)),
            'helper bytes')
    result.update(unmasked=size-len(mask), raw_equal=sum(x == y for x,y in zip(raw,t)))
    print(hex(dest), 'prior helper', size, 'outside RELA', result['unmasked'])
    return result


def check(folder, lane, registry):
    va, fold = LANES[lane][:2]
    caller, decode, grow, grow_fn, count, table_size, jumps = CONFIG[lane]
    xref = read(caller-11, 16)
    require(xref[:5] == bytes.fromhex('ba40420f00') and xref[11] == 232 and
            caller+5+word(xref,12) == va, 'constructor')
    name, eh = lookup(folder, '10checkpoint17h', True)
    raw, refs, sf, ls = function(folder, name)
    tf, t = target(va)
    size = len(t)
    require(len(raw) == size and len(refs) == count and resume == 0x63f0a50, 'extent or count')
    code = list(md.disasm(raw, 0))
    starts = {i.address for i in code}
    edges = [[i.address, i.mnemonic, int(i.op_str,16)] for i in code if i.mnemonic.startswith('j')]
    require(sum(i.size for i in code) == size and len(edges) == jumps and
            all(dst in starts for _,_,dst in edges), 'branch boundary')
    indirect = [[hex(va+i.address),i.op_str] for i in code if i.mnemonic == 'call'
                and not i.op_str.startswith('0x') and 'rip' not in i.op_str]
    require([v for _,v in indirect] == ['qword ptr [rax]'] + ['r14']*(0 if lane == 'slot' else 3)
            + ['rbx']*4 + ['r12']*(2 if lane == 'contract' else 0), 'indirect calls')
    info = unwind(va, eh, sf, ls, tf, code, table_size)
    roles = {k:v for k,v in ROLES.items() if k not in (0x64e9698,0x3d48180,0x3d4c090)}
    roles.update({grow: ('8grow_one', grow_fn), decode: ('6decode17h',None),
                  fold: ('5apply17h',None)})
    if lane == 'contract':
        roles.update({0x64e4fa8: ('9drop_slow',0x5bde820), 0x3d54650: ('StoredCode',None)})
    ends = {i.address+i.size-4:i for i in code}
    bindings, helpers, peers, loc = {}, {}, {}, {}
    fields, mask, placed = [], set(), bytearray(raw)
    for k,(symbol,kind,add) in sorted(refs.items()):
        i = ends[k]
        require(add == -4 and k >= 1 and raw[k:k+4] == bytes(4), 'RELA operand')
        dest = one(d for d,(key,_) in roles.items() if key in symbol)
        child = roles[dest][1]
        require(bindings.setdefault(symbol, dest) == dest, 'symbol ambiguity')
        if child is not None:
            require(kind == 9 and 'rip' in i.op_str and dyn[dest] ==
                    ('glob' if isinstance(child,str) else 'relative',child), 'GOT')
        elif dest == LOCATION:
            require(kind == 2 and i.mnemonic == 'lea', 'Location')
            buf, path = lookup(folder, symbol, False)
            linked = read(dest,24)
            text = read(dyn[dest][1], word(linked,8))
            require(path.endswith(b'rocksdb-0.21.0/src/db_iterator.rs') and
                    text.endswith(b'z_vendor/rocksdb/src/db_iterator.rs') and
                    buf[16:] == linked[16:] == struct.pack('<II',109,51), 'iterator source')
            loc.update(source=buf.hex(), target=linked.hex(), target_path_sha256=sha(text))
        else:
            require(kind == 4 and i.bytes[0] == 232, 'direct')
            if dest != resume and hex(dest) not in helpers:
                helpers[hex(dest)] = helper(folder, symbol, dest)
        peer = child if child is not None else dest
        if isinstance(peer,int) and peer not in (resume, LOCATION, fold):
            w = registry[peer]
            require(sha(read(peer,w['end']-peer)) == w['target_body_sha256'], 'peer identity')
            peers[hex(peer)] = w['id']
        mask.update(range(k,k+4))
        struct.pack_into('<i',placed,k,dest+add-va-k)
        fields.append(dict(offset=k, width=4, type=kind, addend=add,
                           symbol=symbol.split('.llvm.')[0], destination=hex(dest), child=child))
    require(set(bindings.values()) == roles.keys() and len(mask) == count*4, 'coverage')
    require(placed == t and placed != read(va+1,size) and placed[:-1] != t, 'placement')
    for i in range(size):
        placed[i] ^= 1
        require(placed != t, 'mutation')
        placed[i] ^= 1
    for k in refs:
        bad = placed.copy()
        struct.pack_into('<i',bad,k,word(placed,k)+1)
        require(bad != t, 'binding shift')
    diff = [i for i in range(size) if t[i] != raw[i]]
    require(set(diff) <= mask, 'non-relocation bytes')
    print(lane,hex(va),size,'raw',size-len(diff),'unmasked',size-len(mask),'fields',count)
    return raw, dict(start=va,end=va+size,lane=lane,symbol=name,caller=hex(caller),xref=xref.hex(),
                     target_sha256=sha(t),source_body_sha256=sha(raw),raw_equal=size-len(diff),
                     differences=diff,unmasked=size-len(mask),relocations=fields,location=loc,
                     branches=edges,indirect=indirect,unwind=info,helpers=helpers,peers=peers,
                     downstream=trace(LANES[lane]))


def main(args):
    print('RE-009 #3910 Linux x86-64 node #115', SHA)
    registry = {w['start']:w for w in prior.load_registry(ROOT)['windows'] if w['target']=='node115'}
    records, blob = [], bytearray()
    for lane in CONFIG:
        raw, result = check(args.build/lane/'body',lane,registry)
        for va,w in registry.items():
            if result['start'] < w['end'] and va < result['end']:
                require(w['id'] == WINDOW_PREFIX+format(result['start'],'x'), 'overlap '+w['id'])
        result['source_offset'] = len(blob)
        records.append(result)
        blob.extend(raw)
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
        label = r['lane'].title()+' checkpoint prefix scan and LtHash batch merges'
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
    shard.write_text(json.dumps(storage, separators=(",", ":"))+"\n", encoding="utf-8")
    fmt = dict(indent=2) if old.startswith(b"{\n") else dict(separators=(",", ":"))
    index.write_text(json.dumps(doc, ensure_ascii=False, **fmt)+"\n", encoding="utf-8")


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('build', type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    main(ap.parse_args())
