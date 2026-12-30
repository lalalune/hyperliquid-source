"""RE-009 #3910. Full checkpoint consumer extents and the calls below them."""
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

WINDOW_PREFIX = 'node115-storage-checkpoint-consumer-'
XOF, CONCAT, SLOT = 0x36c6100, 0x3d9e820, 0x43bee90
# Object symbol fragment, target slot and resolved value. The direct map
# uses PLT32, the two constants and panic Locations use PC32.
GOT = {
    'malloc': (0x64df480, 0x6355830), 'sdallocx': (0x64df4a0, 0x635de30),
    'memcpy': (0x64df508, 'memcpy'), 'memset': (0x64df750, 'memset'),
    'handle_error': (0x64df498, 0x141e264), 'slice_index_fail': (0x64df570, 0x16817e0),
    'panic_const_add_overflow': (0x64df520, 0x1681da0),
    '6detect17h': (0x64df488, 0x160bee0), '6update17h': (0x64df510, 0x160b3a0),
    '4fill17h': (0x64e1978, 0x1609f60),
}
DIRECT = {'11expand_into17h': XOF, '6concat17h': CONCAT, '10slot_value17h': SLOT,
          '12final_output17h': 0x160ab60, 'drop_in_place': 0x3d102b0,
          'do_reserve': 0x43bd910, '_Unwind_Resume': 0x63f0a50}
LENGTH = {XOF: 398, CONCAT: 406, SLOT: 198, 0x3c29370: 312, 0x3c29090: 384,
          0x3c29210: 351, 0x43d7470: 688, 0x43d79b0: 656, 0x43d7720: 656}


def unwind(va, eh, src, ls, native, code, consumer):
    pos = frames[va]
    cie = pos+4-word(native, 4)
    tc = read(cie, 4+word(read(cie, 4), 0))
    oc = frame(eh, eh.index(src)+4-word(src, 4))
    pad = len(src)-len(native)
    require(src[12:17] == native[12:17] and pad == (4 if va in (CONCAT, 0x3c29090) else 0),
            'FDE range/augmentation')
    skip = 17+src[16]
    require(src[skip:] == native[skip:]+bytes(pad), 'CFI')
    info = dict(fde=hex(pos), source_fde=src.hex(), target_fde=native.hex(),
                cie=hex(cie), source_cie=oc.hex(), target_cie=tc.hex())
    if va == SLOT:
        require(tc == oc and not ls and src[16] == 0, 'slot value CIE')
        return info
    personality = cie+19+word(tc, 19)
    require(tc[:19]+bytes(4)+tc[23:] == oc and tc[9:14] == b'zPLR\0' and
            src[16] == 4 and dyn[personality] == ('relative', 0x5cad7b0), 'CIE')
    addr = pos+17+word(native, 17)
    n = {XOF: 32, CONCAT: 24, 0x3c29370: 20, 0x3c29090: 28, 0x3c29210: 32}.get(va, 24)
    require(len(ls) == n and read(addr, n) == ls != read(addr+1, n), 'LSDA')
    info.update(personality_slot=hex(personality), lsda=hex(addr), table=ls.hex())
    if consumer:
        sites = cleanup(ls, code, True)
        require(sites[1][1:] == [35, len(code)-41], 'landing')
        info['regions'] = sites
        print('FDE', hex(pos), 'CFI equal, LSDA', hex(addr), 'regions', sites)
    return info


def constant(folder, va, symbol, record):
    payload, path = lookup(folder, symbol, False)
    if va == XOF:
        require(path is None and len(payload) == 32 and payload == read(0x457ae0, 32), 'IV')
        record['iv'] = payload.hex()
        return 0x457ae0
    addr = {0x3c29210: 0x646ec98, CONCAT: 0x647a740}[va]
    native = read(addr, 24)
    tag, ptr = dyn[addr]
    name = read(ptr, word(native, 8))
    require(tag == 'relative' and len(payload) == 24, 'Location')
    if va == CONCAT:
        require(native == payload and name == path, 'accum location')
    else:
        require(name.endswith(b'revm-bytecode/src/bytecode/mod.rs') and path.endswith(b'batch.rs')
                and native != payload, 'bytecode location mismatch')
    record['location'] = dict(target=name.decode(), source=Path(path.decode()).name,
                              target_position=list(struct.unpack_from('<II', native, 16)),
                              source_position=list(struct.unpack_from('<II', payload, 16)))
    return addr


def check(folder, key, va, encoder):
    name, eh = lookup(folder, key+'17h', True)
    raw, refs, sf, ls = function(folder, name)
    size = LENGTH[va]
    pos = frames[va]
    tf = read(pos, 4+word(read(pos, 4), 0))
    t = read(va, size)
    require(len(raw) == size == word(tf, 12) == word(sf, 12) and
            pos+8+word(tf, 8) == va and resume == DIRECT['_Unwind_Resume'], 'extent')
    code = list(md.disasm(raw, 0))
    require(sum(i.size for i in code) == size, 'decode')
    ends = {i.address+i.size-4: i for i in code}
    consumer = key == '12consume_iter'
    record = dict(start=va, end=va+size, symbol=name.split('.llvm.')[0],
                  target_sha256=sha(t), source_body_sha256=sha(raw),
                  unwind=unwind(va, eh, sf, ls, tf, t, consumer))
    direct = dict(DIRECT, **{'6encode17h': encoder})
    fields, mask, placed = [], set(), bytearray(raw)
    for k, (symbol, kind, add) in sorted(refs.items()):
        i = ends[k]
        require(raw[k:k+4] == bytes(4) and
                add == (12 if va == XOF and k == 77 else -4), 'RELA operand')
        if kind == 9:
            (dest, value), = [v for s, v in GOT.items() if s in symbol]
            require(dyn[dest] == ('glob' if isinstance(value, str) else 'relative', value)
                    and 'rip' in i.op_str and i.mnemonic in ('mov', 'call'), 'GOTPCREL')
        elif kind == 4:
            dest, = [v for s, v in direct.items() if s in symbol]
            require(i.bytes[0] == 232, 'PLT32')
        else:
            require(kind == 2 and 'rip' in i.op_str, 'PC32')
            dest = constant(folder, va, symbol, record)
        mask.update(range(k, k+4))
        struct.pack_into('<i', placed, k, dest+add-va-k)
        fields.append(dict(offset=k, width=4, type=kind, addend=add, symbol=symbol.split('.llvm.')[0],
                           destination=hex(dest+add+4), binding=dyn.get(dest)))
    require(placed == t and placed != read(va+1, size) and placed[:-1] != t, 'placement')
    for j in range(size):
        placed[j] ^= 1
        require(placed != t, 'mutation')
        placed[j] ^= 1
    for k in refs:
        bad = placed.copy()
        struct.pack_into('<i', bad, k, word(placed, k)+1)
        require(bad != t, 'binding shift')
    diff = [i for i in range(size) if t[i] != raw[i]]
    require(len(mask) == 4*len(refs) and set(diff) <= mask, 'unmasked')
    record.update(differences=diff, raw_equal=size-len(diff), unmasked=size-len(mask),
                  relocations=fields)
    print(hex(va), key, size, 'raw', size-len(diff), 'unmasked', size-len(mask), 'fields', len(refs))
    if consumer:
        require(len(refs) == 7 and target(va) == (tf, t), 'consumer bounds')
        record['operations'] = walk(t, va, True)
        hits = []
        for other, p in frames.items():
            if word(read(p, 16), 12) == size:
                peer = read(other, size)
                if all(x == y or k in mask for k, (x, y) in enumerate(zip(raw, peer))):
                    hits.append(other)
        require(hits == [va], 'alternate masked placements')
        record['hits'] = hits
    else:
        record['object_bytes'] = raw.hex()
    return raw, record


def main(args):
    print('RE-009 #3910 Linux x86-64 node #115', SHA)
    registry = {w['start']: w for w in prior.load_registry(ROOT)['windows'] if w['target'] == 'node115'}
    records, helpers, blob = [], {}, bytearray()
    for lane, group in LANES.items():
        scan, fold, extend, bridge, va, worker, encoder = group
        folder = args.build/lane
        raw, result = check(folder, '12consume_iter', va, encoder)
        result.update(lane=lane, role=lane+' checkpoint row consumer', source_offset=len(blob),
                      xrefs=trace(group), peers={})
        for peer in (scan, fold, extend, bridge, worker, encoder, 0x635de30):
            w = registry[peer]
            require(sha(read(peer, w['end']-peer)) == w['target_body_sha256'], 'peer')
            result['peers'][hex(peer)] = w['id']
        for start, w in registry.items():
            if va < w['end'] and start < result['end']:
                require(w['id'] == WINDOW_PREFIX+format(va, 'x'), 'overlap '+w['id'])
        keys = [('6encode', encoder), ('11expand_into', XOF), ('6concat', CONCAT)]
        if lane == 'slot':
            keys.append(('10slot_value', SLOT))
        for key, addr in keys:
            _, item = check(folder, key, addr, encoder)
            require(helpers.setdefault(hex(addr), item) == item, 'shared helper')
        for k, label in [(2, '6encode'), (3, '11expand_into')]:
            symbol = result['relocations'][k]['symbol']
            require(symbol == helpers[hex(keys[k-2][1])]['symbol'] and label in symbol, 'call target')
        records.append(result)
        blob.extend(raw)
    require(len({r['source_body_sha256'] for r in records}) == 3 and len(helpers) == 6, 'twins')
    doc = dict(target_sha256=SHA, records=records, helpers=helpers)
    for file, content in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if args.write:
            (HERE/file).write_bytes(content)
        require((HERE/file).read_bytes() == content, file)
    print('PASS unique placements, boundaries, byte and binding mutations', sha(blob))
    if args.register:
        register_storage()


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+"/bodies.bin", prefix+"/census.json"
    windows = []
    for r in records:
        start, end = r['start'], r['end']
        label = 'Rayon 1.10.0 '+r['role']
        dep = 'vendored-crates'
        windows.append(dict(id=WINDOW_PREFIX+format(start, "x"), label=label,
                            component="storage", target="node115", dependency=dep,
                            start=start, end=end, evidence=c, target_body_sha256=r["target_sha256"],
                            source_kind="rustc 1.95.0 ThinLTO Rayon with checkpoint row models",
                            boundary_basis="Complete ELF FDE, STT_FUNC, xrefs, CFI and LSDA",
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
