"""RE-009 #3910. Resolve iterator status from the slot scan and LtHash consumer."""
import argparse
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'research/work-items/RE-009-i3910-account-batch'))
# Import the earlier STT_FUNC reader by file to avoid a collision with this module.
import importlib.util
spec = importlib.util.spec_from_file_location('batch', Path(sys.path[0])/'census.py')
batch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(batch)
from check import SHA, addresses, frame, one, prior, require, sha, word
from visitor import data, function, read, rows, secs

WINDOW_PREFIX = 'node115-storage-iterator-status-'
STATUS, SCAN, REMOVE = 0x46f4390, 0x3d4a1f0, 0x3c27d10
N = 232
LENGTH = {STATUS: N, SCAN: 1097, REMOVE: 530}
FDES = {r['start']: r['fde'] for r in rows}


def target_fde(start):
    addr = FDES[start]
    f = read(addr, 4+word(read(addr, 4), 0))
    require(addr+8+word(f, 8) == start and word(f, 12) == LENGTH[start], 'target FDE')
    t = secs['.text']
    require(t['address'] <= start and start+LENGTH[start] <= t['address']+t['size'], 'text')
    return f


def context(dyn):
    result = {}
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    for a, pc, dest, lo, hi in [(REMOVE, 0x3c27d33, SCAN, 0x3c27d2e, 0x3c27d9b),
                                 (SCAN, 0x3d4a4dc, STATUS, 0x3d4a4bb, 0x3d4a553)]:
        target_fde(a)
        ins = {i.address:i for i in md.disasm(read(a, LENGTH[a]), a)}
        call = ins[pc]
        require(call.mnemonic == 'call' and call.size == 5 and call.bytes[0] == 232
                and pc+5+word(call.bytes, 1) == dest, 'incoming')
        require(lo in ins and hi in ins, 'context extent')
        if a == SCAN:
            require(ins[pc+5].op_str == 'eax, 5' and ins[0x3d4a521].op_str == 'eax, 3'
                    and ins[0x3d4a505].mnemonic == 'je' and ins[0x3d4a505].op_str == '0x3d4a526',
                    'status tags')
        else:
            table = 0x3c27d6d+word(ins[0x3c27d66].bytes, 3)
            targets = [table+word(read(table, 24), i*4) for i in range(6)]
            require(table == 0x7b3784 and targets[3] == 0x3c27d76 and targets[5] == 0x3c27d8d,
                    'consumer dispatch')
            slot = 0x3c27d83+word(ins[0x3c27d7d].bytes, 2)
            require(dyn[slot] == ('relative', 0x635de30), 'error release')
            result.update(table=hex(table), targets=list(map(hex, targets)), release=hex(slot))
        result[hex(a)] = dict(pc=hex(pc), destination=hex(dest), start=hex(lo), raw=read(lo, hi-lo).hex())
        print(hex(pc), '->', hex(dest))
    return result


def unwind(eh, src, lsda):
    pos, native = FDES[STATUS], target_fde(STATUS)
    obj_pos = eh.index(src)
    oc = frame(eh, obj_pos+4-word(src, 4))
    c = pos+4-word(native, 4)
    tc = read(c, 4+word(read(c, 4), 0))
    require(not lsda and tc == oc and tc[9:12] == b'zR\0', 'plain CIE')
    require(src[12:17] == native[12:17] and src[16] == 0, 'augmentation')
    require(src[17:] == native[17:]+bytes(4), 'CFI and four DW_CFA_nop')
    return dict(fde=hex(pos), source_fde=src.hex(), target_fde=native.hex(),
                cie=hex(c), cie_hex=oc.hex())


def link(raw, refs, dyn, windows):
    children = {'rocksdb_iter_get_error': 0x5d34970, '_rjem_malloc': 0x6355830,
                '_RNvMNtCslNYArtu3iFV_5alloc6stringNtB2_6String15from_utf8_lossy': 0x141ca00,
                '_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error': 0x141e264}
    imports = {'strlen', 'free', 'memcpy'}
    expected = sorted([*children, *imports, next(k for k in children if k.endswith('handle_error'))])
    require(sorted(s for s,_,_ in refs.values()) == expected, 'call set')
    fields, mask, placed = [], set(), bytearray(raw)
    for off, (label, kind, add) in sorted(refs.items()):
        if label in imports:
            ident = ('glob', label)
        else:
            child = children[label]
            w = windows[child]
            require(label in w['label'] and sha(read(child, w['end']-child)) == w['target_body_sha256'],
                    'registered child '+label)
            ident = ('relative', child)
        dest = one(i for i, entry in dyn.items() if entry == ident)
        require((kind, add) == (9, -4) and 2 <= off <= N-4
                and raw[off-2:off+4] == b'\xff\x15'+bytes(4), 'GOTPCREL call')
        mask.update(range(off, off+4))
        fields.append(dict(offset=off, symbol=label, kind=kind, addend=add,
                           destination=hex(dest), dynamic=ident))
        struct.pack_into('<i', placed, off, dest+add-STATUS-off)
    t = read(STATUS, N)
    require(len(mask) == 32 and placed == t, 'placed mismatch')
    require(placed != read(STATUS+1, N) and placed[:-1] != t, 'boundaries')
    for i in range(N):
        bad = placed.copy()
        bad[i] ^= 1
        require(bad != t, 'byte mutation')
    for off in refs:
        bad = placed.copy()
        struct.pack_into('<i', bad, off, word(bad, off)+1)
        require(bad != t, 'destination shift')
    equal = sum(x == y for x, y in zip(raw, t))
    print(hex(STATUS), 'size', N, 'raw', equal, 'unmasked', N-len(mask),
          'placed', len(placed), 'FDE', hex(FDES[STATUS]))
    print('RELA', ' '.join(f"{r['offset']:x}/{r['kind']}/{r['destination']}" for r in fields))
    return placed, dict(start=STATUS, end=STATUS+N, target_sha256=sha(t), source_offset=0,
                        source_body_sha256=sha(placed), unplaced=raw.hex(), raw_equal=equal, fields=fields)


def main(args):
    print('RE-009 #3910 Linux x86-64 node #115', SHA)
    folder = args.build/'objects'
    dyn, _ = addresses(data, secs)
    ctx = context(dyn)
    batch.NAMES[STATUS] = 'DBRawIteratorWithThreadMode$LT$D$GT$6status17h'
    name, eh = one(batch.find(folder, STATUS))
    raw, refs, src, lsda = function(folder, name)
    require(len(raw) == N, 'extent')
    frames = unwind(eh, src, lsda)
    batch.NAMES[STATUS] = 'DBWALIterator6status17h'
    control = one(batch.find(folder, STATUS))[0]
    neg, edges, _, _ = function(folder, control)
    require(len(neg) == 231 and any(v[0] == 'rocksdb_wal_iter_status' for v in edges.values()), 'WAL')
    print('WAL control', len(neg), 'bytes')
    registry = [w for w in prior.load_registry(ROOT)['windows'] if w['target'] == 'node115']
    for w in registry:
        if STATUS < w['end'] and w['start'] < STATUS+N:
            require(w['id'] == WINDOW_PREFIX+'46f4390', 'overlap '+w['id'])
    blob, r = link(raw, refs, dyn, {w['start']:w for w in registry})
    r.update(unwind=frames, symbol=name)
    doc = dict(target_sha256=SHA, context=ctx, records=[r],
               wal=dict(symbol=control, raw=neg.hex(), fields=edges))
    for file, result in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if args.write:
            (HERE/file).write_bytes(result)
        require((HERE/file).read_bytes() == result, file)
    print('PASS 232 byte flips, 8 destination shifts, truncation, entry shift', sha(blob))
    if args.register:
        register_storage()


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+'/bodies.bin', prefix+'/census.json'
    r = one(records)
    w = dict(id=WINDOW_PREFIX+'46f4390', label='rocksdb 0.21.0 DBRawIteratorWithThreadMode::status',
             component='storage', target='node115', dependency='vendored-crates',
             start=STATUS, end=STATUS+N, evidence=c, target_body_sha256=r['target_sha256'],
             source_kind='published-crate rebuild with eight placed GOTPCREL fields',
             boundary_basis='Complete #115 ELF FDE, STT_FUNC, scan xref, CIE and CFI',
             source=dict(path=b, encoding='binary', offset=0, length=N, body_sha256=bodies_sha))
    return dict(windows=[w], evidence_sha256={b:bodies_sha, c:census_sha})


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
