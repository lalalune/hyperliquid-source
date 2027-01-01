"""RE-005 #3929. Hash vectors and growth reached from both compiled headers."""
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = Path.cwd()/'research/work-items'
PREFIX = 'RE-005-node115-serialization-'
sys.path.insert(0, str(BASE/(PREFIX+'header-clock')))
from headers import ROOT, h, replay, placement, header, three, check, sha
from variant import compare_tag


def sources(high, control):
    node = h.consumer(high).replace('jem_shim::JemShim', 'tikv_jemallocator::Jemalloc')
    decl = node[node.index('pub struct Hash('):node.index('// A distinct pair')]
    node = node.replace(decl, 'pub use bincode_fork::Hash;\n')
    node = node.replace('fn main() {', 'fn main() { std::hint::black_box(bincode_fork::more as *const ());')
    src = h.fork()+'\n'+decl+(HERE/'reserve.rs').read_text()
    if control == 'natural':
        src = src.replace('Aligned>', '[u128; 2]>')
    if control == 'exact':
        src = src.replace('.reserve(n)', '.reserve_exact(n)')
    if high:
        node = node.replace('pub struct Address([u8; 20]);',
                            '#[repr(transparent)] pub struct Octet(u8); pub struct Address([Octet; 20]);')
        i = node.index('impl Decode for Address')
        node = node[:i]+node[i:].replace('Ok(Self(Decode::decode(d)?))',
                                        'Ok(Self(<[u8; 20]>::decode(d)?.map(Octet)))', 1)
        src = src.replace('pub trait Reader {', '''pub trait Reader {
    fn read_array<const N: usize>(&mut self, out: &mut [u8; N]) -> Result<(), DecodeError>;''')
        start = "Reader for SliceReader<'storage> {"
        src = src.replace(start, start+'''
    #[inline(always)]
    fn read_array<const N: usize>(&mut self, out: &mut [u8; N]) -> Result<(), DecodeError> {
        if N > self.slice.len() {
            return Err(DecodeError::UnexpectedEnd { additional: N-self.slice.len() });
        }
        let (head, rest) = self.slice.split_at(N);
        self.slice = rest;
        out.copy_from_slice(head);
        Ok(())
    }
''')
        i = src.index('impl Decode for [u8; 20] {')
        src = src[:i]+src[i:].replace('decoder.reader().read(&mut out)?',
                                     'decoder.reader().read_array(&mut out)?', 1)
    return src, node


def build(out, lib, r, high, jem, control=None):
    out.mkdir()
    flags = ['rustc', '+1.95.0', '-Copt-level=3', '-Coverflow-checks=yes',
             '-Csymbol-mangling-version=v0', '-Adead_code', '-Ldependency='+str(lib.parent),
             '--extern', 'chrono='+str(lib)]
    src, node = sources(high, control)
    mask = (3 if control == 'unwind' else 7) if high else None
    src = src[:src.index('impl IntegerType {')]+r.signed(True)+src[src.index('pub fn scalar32'):]
    src += (BASE/(PREFIX+'peer-chain')/'roots.rs').read_text()
    variant = h.variant(src)
    if mask is not None:
        variant = variant[variant.index('#[inline(never)] pub fn variant'):]
        for j, func in enumerate(('invalid_varint_discriminant', 'varint_decode_u32_slow', 'varint_decode_u64_slow')):
            token = 'pub fn '+func+'<'
            check(src.count(token) == 1, 'helper '+func)
            if mask & (1 << j):
                src = src.replace(token, '#[rustc_nounwind] '+token)
        if mask:
            src = '#![feature(rustc_attrs)]\n'+src
    libs = ['--extern','tikv_jemallocator='+str(jem), '-Ldependency='+str(jem.parent)]
    for name, code in [('bincode_fork', src),
                       ('support', (h.tc['QC']/'support.rs').read_text()+(h.TC/'timed.rs').read_text())]:
        (out/(name+'.rs')).write_text(code)
        env = os.environ.copy()
        env.pop('RUSTC_BOOTSTRAP', None)
        if mask and name == 'bincode_fork':
            env['RUSTC_BOOTSTRAP'] = name
        subprocess.run(flags+['--edition=2021', '--crate-name='+name,
                              '--crate-type=rlib', '-Cembed-bitcode=yes',
                              '-Ccodegen-units=1', name+'.rs'], cwd=out, env=env, check=True)
        libs += ['--extern', f'{name}=lib{name}.rlib']
    (out/'variant.rs').write_text(variant)
    (out/'main.rs').write_text('fn main() { node::roots() }\n')
    common = flags+['--edition=2021', *libs]
    rlib = ['-Cembed-bitcode=yes', '--crate-type=rlib', '-Crelocation-model=pie']
    if high:
        node = node.replace('fn main()', '#[inline(never)] pub fn roots()')
        opts = ['--cfg', 'upper', '-Cllvm-args=-simplifycfg-sink-common=false']
    else:
        node = replay.concrete(node)
        shutil.copyfile(replay.HERE/'wire.rs', out/'wire.rs')
        subprocess.run(common+rlib+['-Ccodegen-units=1', 'wire.rs'], cwd=out, check=True)
        common += ['--extern', 'wire=libwire.rlib']
        opts = []
    node = node.replace('pub fn roots() {', 'pub fn roots() { std::hint::black_box(bincode_fork::slow_paths());')
    (out/'node.rs').write_text(node)
    subprocess.run(common+rlib+['-Ccodegen-units=16', *opts, 'node.rs'], cwd=out, check=True)
    subprocess.run(common+['-Ccodegen-units=4', '--extern', 'node=libnode.rlib', '-Ldependency=.',
                           '-Clto=thin', '-Csave-temps', '--emit=link',
                           '-Cllvm-args=-max-phi-entries-increase-after-removing-empty-block=0',
                           'main.rs'], cwd=out, check=True)
    funcs = list(h.frame['collect_objs'](out))
    found, = [u for u in funcs if '11BlockHeader' in u[2] and '6decode' in u[2]]
    return funcs, *found


GROW, FINISH = 0x5962b60, 0x5963650
GOT = {
    0x64df580: ('_rjem_rallocx', 0x635a790), 0x64df588: ('_rjem_realloc', 0x635a7a0),
    0x64df590: ('_rjem_mallocx', 0x63577f0), 0x64df480: ('_rjem_malloc', 0x6355830),
    0x64df4a0: ('_rjem_sdallocx', 0x635de30), 0x64df498: ('handle_error', 0x141e264),
    0x64df848: ('panic_const_sub_overflow', 0x1681e40), 0x64e4fe8: ('grow_one', GROW),
    0x64e6c38: ('varint_decode_u64_slow', 0x58225c0),
    0x64e6c40: ('invalid_varint_discriminant', 0x5822700),
    0x64e7f78: ('invalid_varint_discriminant', 0x5822700),
}


def edges(high):
    vector, word, wrap, array, table, loc, err = (
        (0x5824340, 0x5821250, 0x4e182e0, 0x5821430, 0x935bdc, 0x64b0ff0, 0x64e7f78) if high else
        (0x232c3c0, 0x2cd7ac0, 0x2e4c0d0, 0x2cd7ca0, 0x60be8c, 0x642e2a0, 0x64e6c40))
    return {
        vector: [word, 0x64df480, 0x64e4fe8, 0x64df4a0, loc, 0x64df848, 0x64df498, 0x64df4a0, 0x63f0a50],
        word: [table, 0x64e6c38, err, err],
        wrap: [array], array: [],
        GROW: [FINISH, 0x64df498],
        FINISH: [0x64df580, 0x64df588, 0x64df590, 0x64df480],
    } | ({0x581fec0: []} if high else {})


def location(t, slots, funcs, o, ref, dst, r):
    obj, sec, val, raw = three['symbol'](funcs, o, ref)
    (off, kind, add, sym), = obj.rel[sec]
    check((off, kind, len(raw)) == (val, 1, 24), 'Location shape')
    ptr, n, line, col = struct.unpack('<QQII', raw)
    path = three['symbol'](funcs, obj, sym)[3][add:add+n]
    check(not ptr and len(path) == n and slots[dst] == 0x434850, 'file operands')
    n2, line2, col2 = struct.unpack('<QII', r.va(t, dst+8, 16))
    target = r.va(t, slots[dst], n2)
    check(target.endswith(b'decoder.rs') and (line2, col2) == (93, 13), 'refund caller')
    return dict(object=[path.decode(), line, col], target=[target.decode(), line2, col2])


def extend(t, slots, built, high, r):
    funcs = built[0]
    root = header(t, h.HIGH if high else h.LOW, built)
    h.controls(t, int(root['start'], 16), root)
    clock = r.trace(t, slots, funcs)
    existing = {int(x['start'], 16): x for x in clock['rows']}
    refs = root['relocations']
    stamp, tag = [x for x in refs if int(x['destination'], 16) in (r.STAMP, r.NS)]
    check(stamp['symbol'] == r.entry(funcs), 'time')
    if high:
        root['tag'] = compare_tag(t, slots, funcs, tag['symbol'], r, existing[r.NS])
    else:
        check(tag['symbol'] in existing[r.NS]['symbols'], 'tag')
    graph = edges(high)
    queue = [(int(x['destination'], 16), x['symbol']) for x in refs
             if x['role'] in ('7Address', '4Hash', '13decode_vec_fn')]
    rows = {}
    for a, name in queue:
        check(a not in rows, 'duplicate')
        o, i = r.get(funcs, name)
        b = o.section(i)
        check(t.fdes[a]['range'] == len(b) and t.table[a] == t.fdes[a]['fde'], 'FDE '+hex(a))
        z = t.body(a, len(b))
        ins = h.decode(z)
        fields = list(h.bundle['relocations'](o, i))
        for x, (_, _, _, ref), dst in zip(fields, o.rel.get(i, []), graph[a], strict=True):
            sym = x['symbol']
            off = x['offset']
            check(x['addend'] == -4 and x['width'] == 4, 'RELA')
            x['destination'] = hex(dst)
            if dst in GOT:
                role, target = GOT[dst]
                check(x['type'] == 9 and z[off-2:off] == b'\xff\x15' and role in sym and
                      slots[dst] == target and target in t.fdes, 'GOT '+hex(dst))
                x['resolved'] = hex(target)
                if target == GROW:
                    queue.append((target, sym))
                if target in existing:
                    check(sym in existing[target]['symbols'], 'shared clock helper')
            elif dst in (0x64b0ff0, 0x642e2a0):
                check(x['type'] == 2 and z[off-3:off] == b'\x48\x8d\x3d', 'panic location')
                x['location'] = location(t, slots, funcs, o, ref, dst, r)
            elif dst in (0x935bdc, 0x60be8c):
                check(x['type'] == 2 and z[off-3:off] == b'\x4c\x8d\x05', 'table')
                obj, sec, base, raw = three['symbol'](funcs, o, ref)
                check(obj is o and base == 0 and raw == bytes(16), 'table object')
                expected = []
                for j, (p, kind, add, symbol) in enumerate(o.rel[sec]):
                    _, _, index, value, _ = o.syms[symbol]
                    check((p, kind, index) == (4*j, 2, i), 'PC32')
                    expected.append(a+value+add-p)
                data = r.va(t, dst, 16)
                x.update(table=data.hex(), targets=r.check_table(data, a, dst, expected, ins))
                for j in range(16):
                    bad = bytearray(data)
                    bad[j] ^= 1
                    three['require_failure'](lambda: r.check_table(bad, a, dst, expected, ins))
            else:
                check(x['type'] == 4 and z[off-1] == 0xe8, 'PLT32')
                if dst == 0x63f0a50:
                    check(sym == '_Unwind_Resume', 'resume')
                else:
                    queue.append((dst, sym.removeprefix('.text.unlikely.').removeprefix('.text.')))
        rows[a] = dict(start=hex(a), size=len(b), fde=hex(t.table[a]), body=b.hex(), sha256=sha(b),
                       target_sha256=sha(z), symbol=name, relocations=fields, **h.frame['extract_frame'](o, i),
                       **three['check_body'](a, b, z, fields))
    check(rows.keys() == graph.keys(), 'vector closure')
    return [root]+clock['rows']+list(rows.values())


def negative(t, r, built, mode, rows):
    funcs, o, i, name = built
    check(o.section(i).hex() == rows[h.HIGH]['body'], 'header control')
    vec, = [x for x in h.bundle['relocations'](o, i) if '13decode_vec_fn' in x['symbol']]
    v, vi = r.get(funcs, vec['symbol'])
    check(v.section(vi).hex() == rows[0x5824340]['body'], 'vector control')
    if mode == 'unwind':
        frame = h.frame['extract_frame'](v, vi)
        lsda = bytes.fromhex(frame['lsda'])
        check(len(lsda) == 26 and lsda[9:] == bytes.fromhex(rows[0x5824340]['lsda'])[4:], 'LSDA')
        return dict(mode=mode, start='0x5824340', **frame)
    entry, = [x for x in h.bundle['relocations'](v, vi) if 'grow_one' in x['symbol']]
    obj, sec = r.get(funcs, entry['symbol'])
    a, n = GROW, 38
    if mode == 'natural':
        check(obj.section(sec).hex() == rows[GROW]['body'], 'unchanged growth')
        entry, = [x for x in h.bundle['relocations'](obj, sec) if 'finish_grow' in x['symbol']]
        obj, sec = r.get(funcs, entry['symbol'].removeprefix('.text.unlikely.'))
        a, n = FINISH, 206
    b = obj.section(sec)
    check(len(b) == n != t.fdes[a]['range'], 'negative '+mode)
    return dict(mode=mode, start=hex(a), symbol=entry['symbol'], size=n, body=b.hex(),
                relocations=list(h.bundle['relocations'](obj, sec)))


def capture(t, slots, jem):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out = Path(tmp)
        lib = placement(True).chrono(out)
        rows = {}
        for high in (False, True):
            r = placement(high)
            built = build(out/str(high), lib, r, high, jem)
            for row in extend(t, slots, built, high, r):
                a = int(row['start'], 16)
                if a in rows:
                    check(a in (0x1628f50, 0x5822490, 0x58225c0, 0x5822700, GROW, FINISH), 'overlap')
                    check(row == rows[a], 'shared '+hex(a))
                else:
                    rows[a] = row
        check(len(rows) == 23, 'unique windows')
        controls = [negative(t, r, build(out/m, lib, r, True, jem, m), m, rows)
                    for m in ('natural', 'exact', 'unwind')]
        return dict(target=r.TARGET, windows=len(rows), rows=list(rows.values()), controls=controls)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    buf = (ROOT/h.TARGET).read_bytes()
    check(sha(buf) == h.SHA, 'target')
    print('Linux x86-64 node #115', h.SHA)
    t = h.frame['Target'](buf)
    slots = {a: d for a, k, d in struct.iter_unpack('<QQq', h.bundle['section'](t, '.rela.dyn')) if k == 8}
    jem = placement(True).wide.allocator(ROOT/'work/serialization-joint-allocator')
    rec = capture(t, slots, jem)
    check(rec == capture(t, slots, jem), 'repeat build')
    print('frames', h.frame['verify_records'](rec, t))
    rows = rec['rows']
    for row in rows:
        b = bytes.fromhex(row['body'])
        three['controls'](t, row, b)
        print(row['start'], hex(int(row['start'], 16)+len(b)), row['raw_equal_bytes'], len(b),
              row['non_relocation_bytes'], len(row['relocations']))
    print('size raw fixed fields hashes', *(sum(row[k] for row in rows) for k in
          ('size', 'raw_equal_bytes', 'non_relocation_bytes')), sum(len(row['relocations']) for row in rows),
          len({row['sha256'] for row in rows}))
    for c in rec['controls']:
        print(c['mode'], c['start'], c.get('size', 26), 'instead of',
              t.fdes[int(c['start'], 16)]['range'] if 'size' in c else 21)
    raw = (json.dumps(rec, indent=1, sort_keys=True)+'\n').encode()
    path = HERE/'records.json'
    if args.write:
        path.write_bytes(raw)
    check(path.read_bytes() == raw, 'record drift')
    print(sha(raw), path.name)


if __name__ == '__main__':
    main()
