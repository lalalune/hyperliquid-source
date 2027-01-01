"""RE-005. Resolve the three upper vote readers by matching their compiled graph."""
import argparse
import json
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()


def packet(name):
    return ROOT/'research/work-items'/('RE-005-node115-serialization-'+name)


sys.path.insert(0, str(packet('joint-limbs')))
import joint
from joint import h, sha, check, three, unwind, qc

FOCUS = (0x542bfd0, 0x542c290, 0x542efe0)
WORD, GROUP = 0x5821250, 0x5821540
TAGS = {
    0x5820c70: '4node11timeout_row', 0x5820e50: '4node6qc_row',
    0x581fec0: '4node7address', GROUP: '2deAyj4_', WORD: '2deyNt',
    0x542bfd0: '4node5proof', 0x542c290: '4node5timed', 0x542efe0: '4node9signature',
    0x58225c0: '22varint_decode_u64_slow', 0x5822700: '27invalid_varint_discriminantyE',
}
TWINS = {WORD: 0x2cd7ac0, 0x542efe0: 0x2e3c0f0}


def build(out, retain=True):
    fork = out/'fork'
    shutil.copytree(packet('addr20-u64-decode')/'harness/bincode-fork/src', fork)
    # Allow the upstream MaybeUninit collector in the temporary comparison crate.
    lib = (fork/'lib.rs').read_text().replace('#![forbid(unsafe_code)]', '')
    lib += (packet('peer-chain')/'roots.rs').read_text()
    de = (fork/'de.rs').read_text().replace('impl Decode for u8 {\n    #[inline(never)]',
                                           'impl Decode for u8 {\n    #[inline(always)]')
    de = de.replace('pub trait Reader {', '''pub trait Reader {
    fn take_fixed(&mut self, dst: &mut [u8]) -> Result<(), DecodeError> { self.read(dst) }''')
    impl = "impl<'storage> Reader for SliceReader<'storage> {"
    de = de.replace(impl, impl+'\n'+(packet('qc-row-chain')/'read.rs').read_text())
    extra = (packet('vote-triples')/'tuple.rs').read_text()
    extra = extra[extra.index('impl<A: Decode'):].replace(
        'D: Decoder>(d: &mut D)', 'R: Reader>(d: &mut DecoderImpl<R, Configuration>)')
    body = (packet('joint-limbs')/'words.rs').read_text()
    path = next((Path.home()/'.cargo/registry/cache').glob('*/bincode-2.0.1.crate'))
    check(sha(path.read_bytes()) == joint.ARCHIVE, 'archive')
    with tarfile.open(path, 'r:gz') as tar:
        unit = tar.extractfile('bincode-2.0.1/src/de/impl_core.rs').read().decode()
    unwind.fork(out, de+body+extra+unit[unit.index('use core::mem'):], lib, 0)
    src = (HERE/'rows.rs').read_text()
    if not retain:
        src = src[:src.index('        address::<')]+src[src.index('        qc_row::<'):]
    (out/'node.rs').write_text(src)
    subprocess.run(['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes',
                    '-Csymbol-mangling-version=v0', '-Clto=thin', '-Ccodegen-units=16',
                    '--crate-name=node', '-Csave-temps' if retain else '--emit=obj',
                    '--extern', 'bincode_fork=libbincode_fork.rlib', 'node.rs'], cwd=out, check=True)
    return list(h.frame['collect_objs'](out))


def select(objs, tag):
    match, = [(o, i, s) for o, i, s in objs if tag in s and '12bincode_fork' in s]
    return match


def scan(t, b, rel):
    mask = set()
    for r in rel:
        p = r['offset']
        check(r['type'] in (2, 4, 9) and r['addend'] == -4 and r['width'] == 4, 'RELA')
        check(b[p:p+4] == bytes(4) and p not in mask, 'unplaced')
        mask.update(range(p, p+4))
    return sorted(a for a, f in t.fdes.items() if f['range'] == len(b) and
                  all(i in mask or x == y for i, (x, y) in enumerate(zip(b, t.body(a, len(b))))))


def predict(a, b, rel, locations):
    linked = bytearray(b)
    for r in rel:
        off = r['offset']
        check(r['type'] == 4 and b[off-1] == 0xe8 and b[off:off+4] == bytes(4), 'direct call')
        dest = locations[r['symbol'].removeprefix('.text.')]
        struct.pack_into('<i', linked, off, dest+r['addend']-(a+off))
    return bytes(linked)


def capture(t, slots):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        objs = build(Path(tmp))
    chosen = {a: select(objs, tag) for a, tag in TAGS.items()}
    candidates, fields = {}, {}
    for a, (o, i, name) in chosen.items():
        rel = list(h.bundle['relocations'](o, i))
        fields[name] = rel
        candidates[name] = scan(t, o.section(i), rel)
        check(candidates[name] == sorted([a]+([TWINS[a]] if a in TWINS else [])), 'scan '+hex(a))
    locations = {s: hits[0] for s, hits in candidates.items() if len(hits) == 1}
    # Only use edges OUTSIDE the three held readers for placement.
    anchors = []
    for caller in (0x5820e50, GROUP):
        o, i, name = chosen[caller]
        base = locations[name]
        code = t.body(base, len(o.section(i)))
        for r in fields[name]:
            if r['type'] != 4:
                continue
            off = r['offset']
            sym = r['symbol'].removeprefix('.text.')
            dst = base+off+4+struct.unpack_from('<i', code, off)[0]
            check(code[off-1] == 0xe8 and dst in candidates[sym], 'anchor')
            check(locations.setdefault(sym, dst) == dst, 'shared anchor')
            anchors.append([hex(base), off, hex(dst)])
    check(len(anchors) == 5 and len(locations) == len(TAGS), 'graph closure')
    blob, rows = b'', []
    for a, (o, i, name) in chosen.items():
        check(locations[name] == a, 'instance')
        f = t.fdes[a]
        b = o.section(i)
        check(t.table[a] == f['fde'] and len(b) == f['range'], 'extent')
        z = t.body(a, len(b))
        rel = fields[name]
        row = dict(start=hex(a), size=len(b), fde=hex(f['fde']), symbol=name,
                   candidates=list(map(hex, candidates[name])), raw=b.hex(), sha256=sha(b),
                   target_sha256=sha(z), relocations=rel, **h.frame['extract_frame'](o, i))
        if a in FOCUS:
            placed = predict(a, b, rel, locations)
            check(placed == z, 'predicted bytes')
            for r in rel:
                s = r['symbol'].removeprefix('.text.')
                wrong = {WORD: 0x2cd7ac0, GROUP: 0x2cd7d90, 0x581fec0: 0x581fec1}[locations[s]]
                check(predict(a, b, rel, locations | {s: wrong}) != z, 'substitution')
            row.update(offset=len(blob), placed_sha256=sha(placed))
            blob += placed
        for r, (_, _, _, ref) in zip(rel, o.rel.get(i, []), strict=True):
            p = r['offset']
            dest = a+p+4+struct.unpack_from('<i', z, p)[0]
            r['destination'] = hex(dest)
            symbol = r['symbol'].removeprefix('.text.')
            if r['type'] == 4:
                check(z[p-1] == 0xe8 and locations[symbol] == dest, 'binding')
            elif r['type'] == 9:
                resolved = slots[dest]
                r['resolved'] = hex(resolved)
                if 'invalid_varint_discriminant' in symbol:
                    alias, j = qc.get(objs, symbol)
                    check(alias.section(j) == t.body(0x5822700, 14) and resolved == 0x5822700, 'alias')
                elif symbol in locations:
                    check(resolved == locations[symbol], 'slow')
                else:
                    tag, addr = {0x64df830: ('unwrap_failed', 0x1680c10),
                                 0x64df848: ('panic_const_sub_overflow', 0x1681e40)}[dest]
                    check(tag in symbol and resolved == addr and addr in t.fdes, 'panic')
            elif dest in joint.LOCS:
                r['data'] = joint.location(t, slots, objs, o, ref, dest)
            else:
                r['data'] = joint.wide.data_ref(t, slots, objs, o, i, ref, dest, a, h.decode(z))
        row.update(three['check_body'](a, b, z, rel))
        rows.append(row)
    rec = dict(target=joint.TARGET, archive=joint.ARCHIVE, anchors=anchors, windows=len(rows), rows=rows)
    rec['frames'] = h.frame['verify_records'](rec, t)
    return rec, blob


def register(rec):
    from vaults_registry_i3925 import replace_windows
    shard = ROOT/'research/byte-windows/fp-serialization.json'
    windows = json.loads(shard.read_text())['windows']
    rel = HERE.relative_to(ROOT).as_posix()
    updates = []
    for row in rec['rows']:
        a = int(row['start'], 16)
        if a not in FOCUS:
            continue
        old, = [w for w in windows if w['id'] == f'node115-re005-vote-tuple-{a:x}']
        check(old['component'] == 'serialization' and old['start'] == a and
              old['end'] == a+row['size'] and old['target_body_sha256'] == row['target_sha256'], 'owner')
        if old['evidence'] == rel+'/records.json':
            continue
        check(old['source']['body_sha256'] == row['sha256'] and
              old['evidence'].endswith('serialization-vote-triples/records.json'), 'prior')
        source = dict(old['source'], path=rel+'/placed.bin', offset=row['offset'],
                      body_sha256=row['placed_sha256'])
        update = dict(old, prior_candidate=old, source=source, evidence=rel+'/records.json',
                      boundary_basis='Complete #115 FDE and CFA, rustc 1.95.0 ThinLTO, '
                                     'PLT32 values predicted from matched helpers and external callers')
        del update['relocations']
        updates.append(update)
    if updates:
        check(len(updates) == 3, 'partial update')
        replace_windows(updates, {rel+'/'+f: sha((HERE/f).read_bytes()) for f in ('records.json', 'placed.bin')})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    data = (ROOT/h.TARGET).read_bytes()
    check(sha(data) == h.SHA, 'node digest')
    t = h.frame['Target'](data)
    slots = {a: d for a, k, d in struct.iter_unpack('<QQq', h.bundle['section'](t, '.rela.dyn')) if k == 8}
    print('Linux x86-64 node #115', h.SHA, 'indexed FDE starts', len(t.fdes))
    rec, blob = capture(t, slots)
    check((rec, blob) == capture(t, slots), 'repeat capture')
    print('two builds agree', rec['frames'])
    print('anchors', rec['anchors'])
    for r in rec['rows']:
        three['controls'](t, r, bytes.fromhex(r['raw']))
        print(r['start'], r['size'], 'raw', r['raw_equal_bytes'], 'fixed', r['non_relocation_bytes'],
              'fields', len(r['relocations']), 'hits', r['candidates'])
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        control = build(Path(tmp), False)
    rec['negative'] = {}
    for a, size in [(0x581fec0, 137), (0x542c290, 614), (0x542efe0, 479)]:
        o, i, _ = select(control, TAGS[a])
        b = o.section(i)
        check(len(b) == size != t.fdes[a]['range'], 'retention control')
        rec['negative'][hex(a)] = dict(size=size, sha256=sha(b))
    print('without three function pointers', rec['negative'])
    print('unplaced size raw fixed fields', *(sum(r[k] for r in rec['rows']) for k in
          ('size', 'raw_equal_bytes', 'non_relocation_bytes')), sum(len(r['relocations']) for r in rec['rows']))
    print('rejected substitutions, bit flips at every byte, truncations and frame mutations')
    print('predicted', len(blob), 'bytes', sha(blob))
    for name, content in [('records.json', (json.dumps(rec, indent=2, sort_keys=True)+'\n').encode()), ('placed.bin', blob)]:
        if args.write:
            (HERE/name).write_bytes(content)
        check((HERE/name).read_bytes() == content, 'drift '+name)
    if args.register:
        register(rec)


if __name__ == '__main__':
    main()
