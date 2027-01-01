"""RE-005 #3929. Trace group weight allocation and long sort from one build."""
import argparse
import json
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
WI = Path.cwd()/'research/work-items'
BASE = 'RE-005-node115-serialization-'
VECTOR_SOURCE = WI/(BASE+'weight-vector')
vote = runpy.run_path(str(WI/(BASE+'vote-bindings')/'trace.py'))
joint, h, sha, check, three = (vote[k] for k in ('joint', 'h', 'sha', 'check', 'three'))
peer = runpy.run_path(str(WI/(BASE+'peer-tree')/'peer.py'))
VECTOR = 0x232d520
ROOT = 0x2dd27c0
EDGES = {
    0x59624d0: [0x5963650, 0x64df498],
    0x4f383e0: [0x64df498, 0x64df480, 0x4fa00e0, 0x64df4a0, 0x64df498, 0x63f0a50, 0x64df4a0, 0x63f0a50],
    0x4fa00e0: [0x64eb498, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64df508, 0x64eb498,
                0x64eb498, 0x64df508, 0x64dfb50, 0x64dfb50, 0x64eb498],
    ROOT: [0x29356c0, VECTOR, 0x2318720, 0x239f350, 0x24ce380, 0x26c6ef0, 0x64e8670, 0x64df4a0, 0x63f0a50],
    0x29356c0: [0x2cd7d20, 0x2cd7ac0],
    VECTOR: [0x2cd7ac0, 0x64df480, 0x64e5018, 0x64df4a0, 0x642e2a0, 0x64df848, 0x64df498, 0x64df4a0, 0x63f0a50],
    0x2cd7ac0: [0x60be8c, 0x64e6c38, 0x64e6c40, 0x64e6c40],
    0x58225c0: [0x935c24, 0x64e7f78, 0x64e7f78],
    0x26c6ef0: [0x64dfb50],
    0x2cd7d20: [], 0x2318720: [], 0x5822700: []
}
SORT = {
    0x4fa00e0: EDGES[0x4fa00e0],
    0x4e7dce0: [0x64dfb50, 0x64dfb50, 0x4e62730, 0x64dfb50, 0x64dfb50, 0x64df508,
                0x64eb498, 0x64dfb50, 0x64df508, 0x4fa00e0, 0x53f6c70, 0x91885c,
                0x649db48, 0x64df6b8, 0x649db60, 0x64df570],
    0x4e62730: [0x64dfb50, 0x64dfb50],
    0x53f6c70: [0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb50, 0x64dfb58,
                0x64df508, 0x63f0a50],
}
IMPORTS = {0x64dfb50: 'memcmp', 0x64df508: 'memcpy'}
SLOTS = {
    0x64df6b8: (0x1680e80, 'panic_fmt'), 0x64df570: (0x16817e0, 'slice_index_fail'),
    0x64dfb58: (0x1686060, 'panic_on_ord_violation'),
    0x64eb498: (0x4e7dce0, 'quicksort'),
    0x64e8670: (0x4f383e0, 'driftsort_main'), 0x64df4a0: (0x635de30, '_rjem_sdallocx'),
    0x64df480: (0x6355830, 'malloc'), 0x64e5018: (0x59624d0, 'grow_one'),
    0x64df848: (0x1681e40, 'panic_const_sub_overflow'), 0x64df498: (0x141e264, 'handle_error'),
    0x64e6c38: (0x58225c0, 'varint_decode_u64_slow'), 0x64e6c40: (0x5822700, 'invalid_varint_discriminant'),
    0x64e7f78: (0x5822700, 'invalid_varint_discriminant'),
}


def build(out, units=8):
    flags = ['rustc', '+1.95.0', '-Copt-level=3', '-Coverflow-checks=yes', '-Csymbol-mangling-version=v0']

    def library(name, src, *extra, edition=2021):
        subprocess.run(flags+[f'--edition={edition}', '--crate-type=rlib', '--crate-name='+name,
                       '-Cembed-bitcode=yes', *extra, '-o', 'lib'+name+'.rlib', src], cwd=out, check=True)

    pair = WI/(BASE+'paired-maps')
    shutil.copyfile(pair/'support.rs', out/'signatures.rs')
    support = (WI/(BASE+'greeting-maps')/'support.rs').read_text()
    reserve = (WI/(BASE+'header-vectors')/'reserve.rs').read_text().replace('Hash', '([u8; 20], u64)')
    (out/'support.rs').write_text(support+'\n#[allow(dead_code)]\n'+reserve)
    library('support', out/'support.rs', f'-Ccodegen-units={units}')
    source = (pair/'pair.rs').read_text()
    start = source.index('    #[inline(never)]', source.index('pub mod vecs'))
    end = source.index('\n}', start)
    source = source[:start]+(VECTOR_SOURCE/'vector.rs').read_text()+source[end:]
    (out/'pair.rs').write_text(source.replace('read_vec::<SliceReader,', 'read_vec::<DecoderImpl<SliceReader, Configuration>,'))
    fork = out/'fork'
    shutil.copytree(WI/(BASE+'addr20-u64-decode')/'harness/bincode-fork/src', fork)
    # This coordinate is an input to the probe, including the source path.
    path = Path('z_forks/bincode-fork/src/de/decoder.rs')
    (out/path).parent.mkdir(parents=True)
    unit = (VECTOR_SOURCE/'decoder.rs').read_text()
    n = unit[:unit.index('self.bytes_read -= n;')].count('\n')
    (out/path).write_text('\n'*(92-n)+unit)
    with (fork/'de.rs').open('a') as f:
        f.write('\n'+(VECTOR_SOURCE/'traits.rs').read_text()+f'include!("../{path}");\n')
    with (fork/'lib.rs').open('a') as f:
        f.write((WI/(BASE+'peer-chain')/'roots.rs').read_text())
    library('bincode_fork', 'fork/lib.rs', '--remap-path-prefix=fork/../=')
    library('jem_shim', WI/(BASE+'codec-wave5')/'harness/jem_shim.rs', '-Ccodegen-units=1', edition=2024)
    original = (WI/(BASE+'heartbeat-snapshot')/'snapshot.rs').read_text()
    helpers = original[original.index('#[inline]\nfn tag'):original.index('impl Decode for Prefix')]
    (out/'options.rs').write_text('use bincode_fork::*;\n'+helpers.replace('fn maybe', 'pub fn maybe'))
    library('options', 'options.rs', '--extern', 'bincode_fork=libbincode_fork.rlib')
    code = (VECTOR_SOURCE/'snapshot.rs').read_text()
    code = code.replace('support::append', 'support::more')
    (out/'snapshot.rs').write_text(code)
    subprocess.run(flags+['--edition=2021', '-Clto=thin', '-Csave-temps', '-Ldependency=.',
                   '-Ccodegen-units=7', '-Crelocation-model=pie', '--extern', 'bincode_fork=libbincode_fork.rlib',
                   '--extern', 'support=libsupport.rlib', '--extern', 'jem_shim=libjem_shim.rlib',
                   '--crate-name=node', '--extern', 'options=liboptions.rlib', 'snapshot.rs'], cwd=out, check=True)
    return list(h.frame['collect_objs'](out))


def capture(t, slots, units):
    edges = SORT if units == 3 else EDGES
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        objs = build(Path(tmp).resolve(), units)
    rows, gaps = {}, {}
    root, = [n for _, _, n in objs if '7Weights11from_reader' in n and '4sort' not in n]

    seen = set()

    def walk(a, name):
        if (a, name) in seen:
            return
        seen.add((a, name))
        (o, idx, _), = [v for v in objs if v[2] == name]
        f = t.fdes[a]
        check(t.table[a] == f['fde'], 'extent start')
        b, z = o.section(idx), t.body(a, f['range'])
        if a not in edges:
            gaps[hex(a)] = dict(symbol=name, size=len(b), target=len(z), sha256=sha(b), target_sha256=sha(z))
            return
        check(len(b) == len(z), 'extent '+hex(a)+' '+str(len(b)))
        if a in rows:
            prior = rows[a]
            if name != prior['symbol']:
                check(a == 0x5822700 and b == z and not o.rel.get(idx), 'alias')
                check(h.frame['linked_program'](h.frame['extract_frame'](o, idx)) ==
                      h.frame['linked_program'](prior), 'alias frame')
                prior['alias'] = name
            return
        rels = list(h.bundle['relocations'](o, idx))
        ins = h.decode(z)
        if a in SORT:
            operands = {pc+i.size-4 for pc, i in ins.items()
                        if 'rip' in i.op_str or i.mnemonic == 'call' and i.imm_size == 4}
            internal = {59, 81, 107} if a == 0x4e62730 else set()
            check(operands == internal | {r['offset'] for r in rels}, 'all sort operands')
            for off in internal:
                check(b[off-1] == 0xe8 and off+4+struct.unpack_from('<i', b, off)[0] == 0, 'pivot call')
        for r, dst, (off, kind, add, ref) in zip(rels, edges[a], o.rel.get(idx, []), strict=True):
            sym = r['symbol'].removeprefix('.text.')
            check(add == -4 and off == r['offset'] and a+off+4+struct.unpack_from('<i', z, off)[0] == dst, 'field')
            r['destination'] = hex(dst)
            if kind == 9:
                if dst in IMPORTS:
                    check(sym == IMPORTS[dst], 'import')
                    continue
                val, tag = SLOTS[dst]
                check(tag in sym and slots[dst] == val and val in t.fdes, 'slot '+hex(dst))
                r['resolved'] = hex(val)
                if val in edges or tag == 'quicksort':
                    walk(val, sym)
            elif kind == 4:
                check(z[off-1] == 0xe8, 'direct')
                if dst == 0x63f0a50:
                    check(sym == '_Unwind_Resume', 'resume')
                else:
                    walk(dst, sym)
            else:
                check(kind == 2, 'PC32')
                if dst == 0x29356c0:
                    walk(dst, sym)
                elif dst == 0x642e2a0 or a == 0x4e7dce0:
                    r['data'] = peer['literal'](t, slots, objs, o, ref, dst)
                else:
                    r['data'] = joint.wide.data_ref(t, slots, objs, o, idx, ref, dst, a, ins)
        rows[a] = dict(start=hex(a), size=len(b), symbol=name, fde=hex(f['fde']), source_hex=b.hex(),
                       target_sha256=sha(z), relocations=rels, **three['check_body'](a, b, z, rels),
                       **h.frame['extract_frame'](o, idx))

    if units == 3:
        top, = [n for o,i,n in objs if 'driftsort_main' in n and 'TAhj14_y' in n and '7cmp_key' in n]
        walk(0x4f383e0, top)
        drift, = [n for o,i,n in objs if '5drift4sort' in n and 'TAhj14_y' in n and '7cmp_key' in n]
        (owner, index), = [(o,i) for o,i,n in objs if n == top]
        check(any(r['symbol'].removeprefix('.text.') == drift
                  for r in h.bundle['relocations'](owner, index)), 'three-unit wrapper edge')
        walk(0x4fa00e0, drift)
    else:
        walk(ROOT, root)
    check(set(rows) == set(edges), 'coverage')
    return dict(target=dict(path=h.TARGET, sha256=h.SHA), windows=len(rows), rows=list(rows.values()), gaps=gaps)



def combined(t, slots):
    first = capture(t, slots, 8)
    second = capture(t, slots, 3)
    by_addr = {r['start']:r for r in first['rows']}
    for r in second['rows']:
        if r['start'] in by_addr:
            prior = by_addr[r['start']]
            check(r['start'] == '0x4fa00e0' and r['source_hex'] == prior['source_hex'], 'drift bytes')
            check(h.frame['linked_program'](r) == h.frame['linked_program'](prior), 'drift frame')
            prior['three_unit_symbol'] = r['symbol']
        else:
            r['units'] = 3
            first['rows'].append(r)
    first['windows'] = len(first['rows'])
    first['gaps'].update(second['gaps'])
    return first


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    data = Path(h.TARGET).read_bytes()
    check(sha(data) == h.SHA, 'digest')
    print('Linux x86-64 node #115', h.SHA)
    t = h.frame['Target'](data)
    dyn = list(struct.iter_unpack('<QQq', h.bundle['section'](t, '.rela.dyn')))
    slots = {a:v for a,k,v in dyn if k == 8}
    for slot, expected in IMPORTS.items():
        sym, = [k>>32 for a,k,_ in dyn if a == slot and k & 0xffffffff == 6]
        name, = struct.unpack_from('<I', h.bundle['section'](t, '.dynsym'), sym*24)
        check(h.bundle['section'](t, '.dynstr')[name:].split(bytes(1), 1)[0] == expected.encode(), 'import')
    caller = 0x2707930
    check(h.decode(t.body(caller, t.fdes[caller]['range']))[21].bytes[0] == 0xe8 and
          caller+26+struct.unpack_from('<i', t.body(caller, 26), 22)[0] == ROOT, 'group')
    rec = combined(t, slots)
    check(rec == combined(t, slots), 'repeat')
    print('two captures agree', h.frame['verify_records'](rec, t))
    rows = rec['rows']
    for r in rows:
        three['controls'](t, r, bytes.fromhex(r['source_hex']))
        print(r['start'], r['size'], r['raw_equal_bytes'], r['non_relocation_bytes'], len(r['relocations']))
    print('total raw fixed', *(sum(r[k] for r in rows) for k in ('size','raw_equal_bytes','non_relocation_bytes')))
    print('gaps', [(a, gap['size'], gap['target']) for a,gap in rec['gaps'].items()])
    by_addr = {int(r['start'],16): r for r in rows}
    trees = json.loads((WI/(BASE+'heartbeat-bindings')/'trees.json').read_text())
    check(trees['target'] == rec['target'], 'tree target')
    for a, twins in [(0x4f383e0, [0x4f45180, 0x4f39af0]), (0x4fa00e0, [0x4f673a0, 0x4faa980]),
                     (0x4e7dce0, [0x4e9a0e0, 0x4eacf10])]:
        row = by_addr[a]
        code = bytes.fromhex(row['source_hex'])
        for twin in twins:
            other, = [x for x in trees['rows'] if x['start'] == hex(twin)]
            check(other['source_hex'] == row['source_hex'] and t.fdes[twin]['range'] == len(code), 'twin')
            three['require_failure'](lambda: three['check_body'](twin, code, t.body(twin, len(code)), row['relocations']))
        print(hex(a), 'rejected identical objects at', *map(hex,twins))
    for a, slot in [(0x232cb60, 0x64e5000), (VECTOR, 0x64e5018)]:
        z = t.body(a, t.fdes[a]['range'])
        check(len(z) == 547 and z[350:352] == bytes.fromhex('ff15') and
              a+356+struct.unpack_from('<i',z,352)[0] == slot and slots[slot] == 0x59624d0, 'growth slot')
        print(hex(a), hex(slot), hex(slots[slot]))
    vec, = [r for r in rows if r['start'] == hex(VECTOR)]
    code = bytes.fromhex(vec['source_hex'])
    three['require_failure'](lambda: three['check_body'](0x232cb60, code, t.body(0x232cb60, len(code)), vec['relocations']))
    check(rec['gaps']['0x4f383e0']['size'] == 295, 'three-unit long sort')
    check(rec['gaps']['0x4e7dce0']['size'] == 1524, 'eight-unit quicksort')
    print('rejected one bit flip per byte, truncations, frame changes and vector twin')
    payload = (json.dumps(rec, indent=2, sort_keys=True)+'\n').encode()
    path = HERE/'records.json'
    if args.write:
        path.write_bytes(payload)
    check(path.read_bytes() == payload, 'drift')
    print(path.name, sha(payload))


if __name__ == '__main__':
    main()
