"""RE-012. Distinguish the two serde_json unreachable arms in #115 TCP reporting."""
import argparse
import json
import os
from pathlib import Path
import runpy
import struct
import sys
import tarfile
import tomllib

HERE = Path(__file__).resolve().parent
EARLY = HERE.parent/'RE-012-node115-report-endpoints'
sys.path.insert(0, str(HERE.parent/'RE-012-node115-registry-keys'))
from replay import SHA256, Units, compare, displacement, image, require, row, sha, stable

POLL, TOTAL, FRAME, INTEGER = 0x4784e90, 0x476f710, 0x4774800, 0x4776000
DIGITS, MESSAGE, JSON_LOC, ITOA_LOC = 0x7e14cc, 0x7e1596, 0x6496c18, 0x6496600
RESERVE, COPY, PANIC, SUB, ADD = 0x4787e90, 0x64df508, 0x64df730, 0x64df848, 0x64df520
SLOTS = {PANIC: ('panicking5panic', 0x1680e60), SUB: ('panic_const_sub_overflow', 0x1681e40),
         ADD: ('panic_const_add_overflow', 0x1681da0)}
FIELDS = [DIGITS]*3 + [COPY, MESSAGE, JSON_LOC, PANIC, RESERVE, RESERVE, ITOA_LOC, SUB, ITOA_LOC, ADD]
LITERALS = {DIGITS: ''.join(f'{x:02}' for x in range(100)).encode(),
            MESSAGE: b'internal error: entered unreachable code'}
ELT = 'SerializeTuple$GT$17serialize_element'


def archives():
    home = Path(os.environ.get('CARGO_HOME', Path.home()/'.cargo'))
    packages = tomllib.loads((HERE/'Cargo.lock').read_text())['package']
    out = {}
    for name, version in [('itoa', '1.0.11'), ('serde_json', '1.0.154')]:
        pkg, = [p for p in packages if p['name'] == name]
        require(pkg['version'] == version, 'version')
        prefix = name+'-'+version
        archive = next(p for p in sorted((home/'registry/cache').glob('*/'+prefix+'.crate'))
                       if sha(p.read_bytes()) == pkg['checksum'])
        if name == 'serde_json':
            with tarfile.open(archive, 'r:gz') as tar:
                src = tar.extractfile(prefix+'/src/ser.rs').read().decode().splitlines()
            for arm, feature, line, col in [('Number', 'arbitrary_precision', 508, 40),
                                             ('RawValue', 'raw_value', 510, 42)]:
                require(src[line-2].strip() == f'#[cfg(feature = "{feature}")]'
                        and f'Compound::{arm} ' in src[line-1]
                        and src[line-1].index('unreachable!')+1 == col, 'source arm')
        out[prefix] = pkg['checksum']
    return out


def locate(u, fn, field):
    off, typ, a, sym = field
    owner, sec, pos = u.data(fn[0], sym)
    (ptr, k, add, ref), = owner.rela(sec)
    require((typ, a, ptr-pos, k) == (2, -4, 0, 1), 'location pointer')
    base, size, line, col = struct.unpack_from('<QQII', owner.data[sec], pos)
    require(base == 0, 'location addend')
    file, s, start = u.data(owner, ref)
    text = file.data[s][start+add:start+add+size].decode()
    return '/'.join(text.split('/')[-3:]), line, col


def bind(im, u, fn, helper, body, field, dest):
    off, k, a, sym = field
    require(a == -4 and displacement(INTEGER, body, off) == dest, 'redirect')
    name = stable(sym[0])
    r = dict(offset=off, destination=dest, symbol=name)
    if dest in LITERALS:
        owner, sec, pos = u.data(fn[0], sym)
        expected = LITERALS[dest]
        require(k == 2 and owner.data[sec][pos:pos+len(expected)] == expected ==
                im.read(dest, len(expected)), 'literal')
        r['bytes'] = expected.hex()
    elif dest in (JSON_LOC, ITOA_LOC):
        file, line, col = locate(u, fn, field)
        target, tl, tc = im.location(dest, im.relative())
        path = 'serde_json-1.0.154/src/ser.rs' if dest == JSON_LOC else 'itoa-1.0.11/src/lib.rs'
        suffix = '/serde_json/src/ser.rs' if dest == JSON_LOC else '/itoa/src/lib.rs'
        require(file == path and target.endswith(suffix) and (line, col) == (tl, tc) ==
                ((510, 42) if dest == JSON_LOC else (224, 1)), 'source arm')
        r.update(source=file, target_suffix=suffix, line=line, column=col)
    elif dest in SLOTS:
        suffix, callee = SLOTS[dest]
        require(k == 9 and name.endswith(suffix) and im.relative()[dest] == callee, 'panic target')
        r['target'] = im.exact_fde(callee)
    elif dest == COPY:
        require(k == 9 and im.imports[dest] == name == 'memcpy', 'copy import')
    else:
        require(dest == RESERVE and k == 4 and u.func(fn[0], sym) == helper, 'shared reserve')
        r['target'] = im.exact_fde(dest)
    return r


def paths(im, u, mode):
    # Resolve via the reporter vtable. There are two equal-sized generated
    # serialize_element bodies. Never select the field by length or byte hash.
    tasks = runpy.run_path(str(HERE.parent/'RE-012-node115-report-timers/proof.py'))
    u.group = {obj for entries in u.all.values() for obj, *_ in entries}
    tables = tasks['vtables'](u)
    poll = tables[tasks['LZ4']][1]
    writer = u.child(poll, 297, '4logs5write')
    frame = u.child(writer, 361, '11write_frame')
    offsets = (243, 256) if mode == 'base' else (245, 258)
    # ThinLTO can inline RecordWriter::write_record in the uncredited frame.
    # Require the complete known caller hashes in both cases.
    inlined = len(writer[3]) == 496
    if inlined:
        require(all(any(name in sym[0] for _, _, _, sym in frame[0].rela(frame[2]))
                    for name in ('Liner6writer', 'FlushGate4tick', 'Liner5flush')), 'inlined writer')
        offsets = (246, 261) if mode == 'base' else (248, 263)
    fields = [u.child(frame, x, ELT) for x in offsets]
    require(fields[0] == fields[1], 'count pair')
    # The first two loads are by value. The ratio follows the serializer
    # tag check and shares its cold path with the integer element writer.
    require(im.read(0x47748da, 4) == bytes.fromhex('498b7710')
            and im.read(0x47748e8, 4) == bytes.fromhex('498b7718')
            and im.read(0x47748f6, 5) == bytes.fromhex('807c243801')
            and im.read(0x47748fb, 2) == b'\x0f\x84'
            and displacement(0x47748fb, im.read(0x47748fb, 6), 2) == 0x4774b12,
            'aggregate integer loads and tag')
    for at, field, target in [(0x4774b12, 3, MESSAGE), (0x4774b19, 3, JSON_LOC), (0x4774b25, 2, PANIC)]:
        require(displacement(at, im.read(at, field+4), field) == target, 'shared cold path')
    if mode in ('number', 'raw-value'):
        line = next(f for f in frame[0].rela(frame[2]) if f[0] == (865 if inlined else 811))
        require(locate(u, frame, line)[1:] == ((510, 42) if mode == 'raw-value' else (508, 40)),
                'rebuilt ratio branch')
    calls = []
    for pc, source, dest in [(0x47853bd, POLL, TOTAL), (0x476f875, TOTAL, FRAME),
                             (0x47748e3, FRAME, INTEGER), (0x47748f1, FRAME, INTEGER)]:
        b = im.read(pc, 5)
        require(im.fde(pc) == im.exact_fde(source) and b[0] == 0xe8
                and displacement(pc, b, 1) == dest, 'caller')
        calls.append(dict(site=pc, instruction=b.hex(), destination=im.exact_fde(dest)))
    result = dict(calls=calls, source_offsets=[297, 361, *offsets],
                  callers=[dict(bytes=len(f[3]), sha256=sha(f[3])) for f in [poll, writer, frame]])
    if mode == 'raw-value':
        peer = u.child(u.child(poll, 254, '4logs5write'), 377, '11write_frame')
        seq = u.child(peer, 174 if inlined else 173, '11collect_seq')
        for o in (134, 146, 643, 655):
            require(u.child(seq, o, ELT)[3] == fields[0][3], 'rebuilt peer integer')
        for pc in (0x4776e7d, 0x4776ee2, 0x47770f7, 0x4777166):
            b = im.read(pc, 5)
            require(im.fde(pc)[0] == 0x4776de0 and b[0] == 0xe8 and
                    displacement(pc, b, 1) == 0x4779320, 'target peer uses itoa directly')
        result['peer_mismatch'] = [len(seq[3]), im.exact_fde(0x4776de0)]
    return result, fields[0]


def run(directory, mode):
    im, u = image(), Units(directory, 'json-reports')
    trace, fn = paths(im, u, mode)
    info = row(im, u, INTEGER, fn, 0)
    result = dict(target_sha256=SHA256, mode=mode, archives=archives(), trace=trace, records=[info])
    if mode in ('base', 'both'):
        count = 528 if mode == 'base' else 592
        require(info['source_size'] == count and info['comparison'] is None, 'control extent')
        if mode == 'both':
            arms = [locate(u, fn, f)[1:] for f in fn[0].rela(fn[2]) if f[0] in (463, 481)]
            require(sorted(arms) == [(508, 40), (510, 42)], 'both feature arms')
            info['arms'] = arms
        return result, fn[3]
    require(info['comparison']['relocation_qualified'], 'instructions')
    helper = u.child(fn, 478, 'do_reserve_and_handle')
    reserve = row(im, u, RESERVE, helper, len(fn[3]))
    require(reserve['comparison']['relocation_qualified'], 'reserve mismatch')
    body = bytes.fromhex(info['target'])
    masked = set()
    bindings, rejected = [], []
    for field, dest in zip(fn[0].rela(fn[2]), FIELDS, strict=True):
        off = field[0]
        try:
            bindings.append(bind(im, u, fn, helper, body, field, dest))
        except ValueError as exc:
            require(mode == 'number' and str(exc) == 'source arm' and dest == JSON_LOC and
                    locate(u, fn, field) == ('serde_json-1.0.154/src/ser.rs', 508, 40), 'unexpected rejection')
            rejected.append(dict(offset=off, source=locate(u, fn, field), target=[510, 42]))
        masked.update(range(off, off+4))
        bad = bytearray(body)
        bad[off] ^= 1
        require(compare(fn[3], bad, info['relocations'])['relocation_qualified'], 'relocation mask')
        try:
            bind(im, u, fn, helper, bad, field, dest)
        except ValueError as exc:
            require(str(exc) == 'redirect', 'failed for another reason')
            continue
        raise ValueError('undetected redirect')
    require(len(rejected) == int(mode == 'number'), 'feature distinction')
    for i in set(range(len(body))) - masked:
        bad = bytearray(body)
        bad[i] ^= 1
        require(not compare(fn[3], bad, info['relocations'])['relocation_qualified'], 'body control')
    info.update(bindings=bindings, rejected=rejected,
                controls=dict(unmasked=len(body)-len(masked), redirects=len(FIELDS)))
    result['supporting'] = [reserve]
    return result, fn[3]+helper[3]


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('directory', type=Path)
    p.add_argument('mode', choices=['raw-value', 'base', 'number', 'both'])
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    data, raw = run(args.directory, args.mode)
    stem = 'records' if args.mode == 'raw-value' else args.mode
    # The comparison records retain the original trace. The second build
    # contributes only the caller hashes and offsets that differ.
    if data['trace']['callers'][1]['bytes'] == 496:
        expected = json.loads((HERE/(stem+'.json')).read_text())
        expected['trace'].update(json.loads((HERE/'inlined.json').read_text())[stem])
        require(json.loads(json.dumps(data)) == expected, 'inlined trace or body changed')
        require(raw == bytes.fromhex((HERE/(stem+'.hex')).read_text()), 'compiler bytes')
        print('inlined writer verified', data['trace']['source_offsets'])
    else:
        for path, content in [(HERE/(stem+'.json'), json.dumps(data, indent=2)+'\n'),
                              (HERE/(stem+'.hex'), raw.hex()+'\n')]:
            if args.write:
                path.write_text(content)
            require(path.read_text() == content, path.name)
    info = data['records'][0]
    print(args.mode, info['source_size'], info['comparison'] and info['comparison']['raw_equal_bytes'],
          info.get('controls'), len(info.get('bindings', [])), info.get('rejected'))
