"""Offline RE-005 #115 heartbeat snapshot decoder."""
import argparse
import capstone
import json
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = HERE.parent / 'RE-005-node115-serialization-paired-maps'
prior = runpy.run_path(str(PREV / 'rebuild.py'))
qc, tc, base, frame = (prior[k] for k in ('qc', 'tc', 'base', 'frame'))
compare, check, sha, extract = (prior[k] for k in ('compare', 'check', 'sha', 'extract'))
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MAPS = HERE.parent / 'RE-005-node115-serialization-greeting-maps'
SNAP, TAIL, STAKES, PREFIX = 0x2702800, 0x2db0090, 0x2784440, 0x2781da0
GOT = {0x64e8658: 0x4f44890, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}
FREE, RESUME = prior['FREE'], prior['RESUME']
CLEAN = (9, 'panic_in_cleanup', 0x64df4c0)
NEXT = (4, 'dying_next', 0x2447f90)
SET_DROP = (4, '4Drop4drop', 0x246e3a0)
OPTION_DROP = (4, '6option6Option', STAKES)
OPTIONS = 0x2cf04a0
RANGE = (2, 'anon.', 0x451270)
CLEAN_STAKES = (4, 'drop_in_place', 0x2e064e0)
EDGES = {
    SNAP: [(4, '6Prefix', 0x2cf04a0), (2, '5entry', 0x29356c0), (4, '8read_vec', 0x232cb60),
           (4, '7Weights8from_vec', TAIL), OPTION_DROP, NEXT, SET_DROP, CLEAN,
           (4, 'drop_in_place', PREFIX), RESUME, CLEAN],
    OPTIONS: [RANGE, RANGE, (4, '5Group', 0x2707930), RANGE, RANGE, (4, '7members', 0x232b4e0),
              (2, '.rodata', 0x5eb108), (2, '.rodata', 0x5eb150),
              CLEAN_STAKES, CLEAN_STAKES, RESUME, CLEAN],
    TAIL: [(4, 'dedup_by', 0x2318720), (4, 'BTreeMap', 0x23a87b0), (4, 'shrink_to', 0x24ce380),
           (4, 'insertion_sort_shift_left', 0x26c6ef0), (9, 'driftsort_main', 0x64e8658), FREE, RESUME],
    STAKES: [FREE, (4, '4Drop4drop', 0x2474d20), NEXT, SET_DROP, RESUME, CLEAN],
    PREFIX: [OPTION_DROP, NEXT, SET_DROP, RESUME, CLEAN],
    0x2318720: [],
}


def prefix_object(funcs):
    # The negative comparison also references anonymous .rodata sections.
    (obj, idx, symbol), = [f for f in funcs if '6Prefix' in f[2] and '6Decode6decode' in f[2]]
    refs = []
    for off, kind, addend, ref in sorted(obj.rel[idx]):
        name, _, sec, _, _ = obj.syms[ref]
        check(kind in (2, 4, 9), 'prefix relocation kind')
        refs.append(dict(offset=off, type=kind, width=4, addend=addend,
                         symbol=name or f'section {sec}'))
    return obj.section(idx), symbol, refs, None


def cross_crate_prefix(funcs):
    (obj, idx, symbol), = [f for f in funcs if '6Prefix' in f[2] and '6Decode6decode' in f[2]]
    refs, data = [], {}
    for off, kind, addend, ref in sorted(obj.rel[idx]):
        name, _, sec, value, _ = obj.syms[ref]
        check(value == 0, 'symbol offset')
        if not name:
            name = obj.section_name(sec)
        if kind == 2:
            if sec:
                check(not obj.rel.get(sec), 'literal references')
                raw = obj.section(sec)
            else:
                # ThinLTO imports the reference to the range from another CGU.
                (raw,) = [o.section(j) for o in {f[0] for f in funcs}
                          for n, k, j, v, size in o.syms
                          if n == name and k == 1 and j and v == 0 and size == 16
                          and not o.rel.get(j)]
            data[off] = raw
        refs.append(dict(offset=off, type=kind, width=4, addend=addend, symbol=name))
    return (obj.section(idx), symbol, refs, frame['extract_frame'](obj, idx)), data


def build(default=False, separate=False):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as directory:
        tmp = Path(directory)
        for src, dest in [(PREV/'pair.rs', 'pair.rs'), (PREV/'support.rs', 'signatures.rs'),
                          (MAPS/'support.rs', 'support.rs'), (HERE/'snapshot.rs', 'snapshot.rs')]:
            shutil.copyfile(src, tmp/dest)

        def rustc(*args, edition=2021):
            subprocess.run(['rustc', '+1.95.0', f'--edition={edition}', *base['FLAGS'][1:], *args],
                           cwd=tmp, check=True)

        for name, src in [('support', tmp/'support.rs'), ('bincode_fork', base['FORK']),
                          ('jem_shim', tc['JEM'])]:
            jem = name == 'jem_shim'
            extra = ['-Ccodegen-units=1'] if jem else []
            rustc('--crate-type=rlib', f'--crate-name={name}', '-Cembed-bitcode=yes', *extra,
                  '-o', f'lib{name}.rlib', src, edition=2024 if jem else 2021)
        cfg = [] if default else ['-Cllvm-args=-import-instr-limit=70']
        if separate:
            src = tmp / 'snapshot.rs'
            text = src.read_text(encoding="utf-8")
            start = text.index('#[inline]\nfn tag')
            end = text.index('impl Decode for Prefix')
            helpers = text[start:end].replace('fn maybe', 'pub fn maybe')
            (tmp / 'options.rs').write_text('use bincode_fork::*;\n' + helpers, encoding="utf-8")
            src.write_text(text[:start] + 'use options::maybe;\n' + text[end:], encoding="utf-8")
            rustc('--crate-type=rlib', '--crate-name=options', '-Cembed-bitcode=yes',
                  '--extern', 'bincode_fork=libbincode_fork.rlib', 'options.rs')
            cfg = ['--extern', 'options=liboptions.rlib']
        rustc('--crate-type=bin', '--emit=obj', '-Ccodegen-units=16', '-Crelocation-model=pie',
              '--extern', 'bincode_fork=libbincode_fork.rlib', '--extern', 'support=libsupport.rlib',
              '--extern', 'jem_shim=libjem_shim.rlib', '--crate-name=node', *cfg, tmp/'snapshot.rs')
        funcs = frame['collect_objs'](tmp)
        snap = extract(funcs, '8Snapshot', '6Decode6decode')
        if separate:
            return cross_crate_prefix(funcs)
        if default:
            return len(snap[0])
        return {SNAP: snap, TAIL: extract(funcs, '_RNvMs_', '7Weights8from_vec'),
                STAKES: extract(funcs, 'drop_in_place', '6option6Option', '5Group'),
                PREFIX: extract(funcs, 'drop_in_place', '6Prefix'),
                0x2318720: extract(funcs, 'dedup_by', '7Weights'),
                'prefix': prefix_object(funcs)}


def validate(va, body, target, rels, edges=None):
    if edges is None:
        edges = EDGES[va]
    for r, (kind, token, dest) in zip(rels, edges, strict=True):
        i = r['offset']
        op = {2: b'\x48\x8d\x15', 4: b'\xe8', 9: b'\xff\x15'}[kind]
        if va == OPTIONS and kind == 2:
            op = bytes.fromhex({51: '488d05', 94: '488d05', 326: '488d0d', 374: '488d0d',
                                473: '488d15', 606: '488d3d'}[i])
        check((r['type'], r['width'], r['addend']) == (kind, 4, -4) and token in r['symbol'], token)
        check(body[i-len(op):i+4] == op + bytes(4), 'unlinked instruction')
        check(va + i + 4 + struct.unpack_from('<i', target, i)[0] == dest, 'destination')
    metrics = compare(body, target, rels)
    check(metrics['relocation_qualified'], 'unmasked mismatch')
    return metrics


def report(t, built):
    qc['slots'](t)  # includes _Unwind_Resume JUMP_SLOT and symbol
    s = t.secs['.rela.dyn']
    slots = {a: v for a, k, v in struct.iter_unpack('<QQq', t.data[s['offset']:s['offset']+s['size']])
             if k == 8 and a in GOT}
    check(slots == GOT, 'relative slots')
    caller = 0x232b210
    check(base['calls'](t.body(caller, t.fdes[caller]['range']), caller)[0x232b276] == SNAP, 'caller')
    for parent, index, child in [(SNAP, 3, TAIL), (SNAP, 4, STAKES), (SNAP, 8, PREFIX),
                                 (PREFIX, 0, STAKES), (TAIL, 0, 0x2318720), (SNAP, 0, 'prefix')]:
        check(built[parent][2][index]['symbol'] == built[child][1], 'compiled child')
    for index, other in [(5, 1), (6, 2)]:
        check(built[SNAP][2][index]['symbol'] == built[PREFIX][2][other]['symbol']
              == built[STAKES][2][other+1]['symbol'], 'shared cleanup')
    check(not built[0x2318720][2] and built[0x2318720][0] == t.body(0x2318720, t.fdes[0x2318720]['range']),
          'dedup body')
    literals = {}
    ro = t.secs['.rodata']
    for r, (kind, _, dest) in zip(built[OPTIONS][2], EDGES[OPTIONS], strict=True):
        if kind != 2:
            continue
        raw = built['data'][r['offset']]
        check(len(raw) == {0x451270: 16, 0x5eb108: 72, 0x5eb150: 101}[dest], 'data length')
        offset = dest - ro['address']
        check(0 <= offset <= ro['size'] - len(raw), 'data bounds')
        pos = ro['offset'] + offset
        check(t.data[pos:pos+len(raw)] == raw, 'literal content')
        literals[hex(dest)] = raw.hex()
    check(len(literals) == 3 and bytes.fromhex(literals['0x451270']) ==
          struct.pack('<QII', 0, 0, 1), 'inclusive option range')
    rows, blob = [], bytearray()
    for va, edges in EDGES.items():
        body, sym, rels, unwind = built[va]
        target = t.body(va, t.fdes[va]['range'])
        check(len(body) == len(target) and t.table[va] == t.fdes[va]['fde'], 'extent')
        metrics = validate(va, body, target, rels)
        for _, token, dest in edges:
            check(hex(dest) in literals or token == '_Unwind_Resume' or
                  GOT.get(dest, dest) in t.fdes, 'callee')
        matches = sorted(hex(a) for a, f in t.fdes.items() if f['range'] == len(body) and
                         compare(body, t.body(a, len(body)), rels)['relocation_qualified'])
        rows.append(dict(start=hex(va), size=len(body), fde=hex(t.table[va]), symbol=sym, **unwind,
                         source_sha256=sha(body), target_sha256=sha(target), matches=matches,
                         offset=len(blob), **metrics, relocations=[
                             dict(r, destination=hex(a)) for r, (_, _, a) in zip(rels, edges)]))
        blob.extend(body)
    check(rows[0]['matches'] == [hex(SNAP)], 'ambiguous snapshot')
    check(rows[1]['matches'] == [hex(OPTIONS)], 'ambiguous prefix')
    prefix, _, refs, _ = built['prefix']
    original = t.body(0x2cf04a0, t.fdes[0x2cf04a0]['range'])
    check(len(prefix) == len(original), 'prefix extent')
    mismatch = compare(prefix, original, refs)
    # Localize the residual without treating reordered instructions as equal.
    offsets = mismatch['non_relocation_difference_offsets']
    check(len(offsets) == 32 and min(offsets) == 253 and max(offsets) == 303,
          'prefix difference changed')
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    def stores(code):
        ins = list(decoder.disasm(code[253:304], 0x2cf059d))
        check(len(ins) == 10 and sum(i.size for i in ins) == 51, 'prefix block')
        return [i.mnemonic + ' ' + i.op_str for i in ins]
    src_ops, dst_ops = stores(prefix), stores(original)
    check(dst_ops == src_ops[-2:] + src_ops[1:-2] + src_ops[:1], 'store order')
    check(t.fdes[0x2e064e0]['range'] == len(built[STAKES][0]), 'cleanup twin extent')
    calls = base['calls'](original, 0x2cf04a0)
    for pc, dest in [(0x2cf0540, 0x2707930), (0x2cf064f, 0x232b4e0),
                     (0x2cf0760, 0x2e064e0), (0x2cf0772, 0x2e064e0)]:
        check(calls[pc] == dest, 'prefix call')
    # Two inbound edges use different copies of the same cleanup body.
    twin = t.body(0x2e064e0, 232)
    validate(0x2e064e0, built[STAKES][0], twin, built[STAKES][2], edges=EDGES[STAKES])
    rec = dict(target=dict(path=base['TARGET'], sha256=SHA), windows=len(rows), rows=rows,
               caller=['0x232b210', '0x232b276'], got={hex(a): hex(b) for a, b in GOT.items()},
               prefix_data=literals, same_crate_prefix=dict(start='0x2cf04a0', size=len(prefix), source_hex=prefix.hex(),
                                     target_sha256=sha(original), relocations=refs,
                                     source_ops=src_ops, target_ops=dst_ops,
                                     cleanup_twin_sha256=sha(twin), **mismatch))
    rec['unwind'] = frame['verify_records'](rec, t)
    return rec, bytes(blob)


def register(rec, blob):
    from vaults_registry_i3925 import upsert_windows, load
    path = str(HERE.relative_to(ROOT))
    evidence, source = path + '/records.json', path + '/bodies.bin'
    entries = []
    occupied = load()['windows']
    for index, label in enumerate(['heartbeat snapshot Decode', 'heartbeat optional stakes and set Decode']):
        row = rec['rows'][index]
        va = int(row['start'], 16)
        key = f'node115-re005-heartbeat-snapshot-{va:x}'
        end = va + row['size']
        check(not any(w['target'] == 'node115' and w['id'] != key and w['start'] < end and
                      w['end'] > va for w in occupied), 'overlapping window')
        entries.append(dict(
            id=key, component='serialization', target='node115', start=va, end=end,
            toolchain_condition=('Separate options rlib, 16 CGUs, default import limit' if va == OPTIONS
                                 else 'Snapshot probe uses -Cllvm-args=-import-instr-limit=70'),
            label=f'bincode_fork {label} ({va:#x})',
            source_kind='first-party clean-room rebuild',
            boundary_basis='Complete #115 FDE with matching CFA and LSDA, rustc 1.95.0 unlinked',
            target_body_sha256=row['target_sha256'], evidence=evidence,
            source=dict(path=source, encoding='binary', offset=row['offset'], length=row['size'],
                        body_sha256=row['source_sha256']),
            relocations=dict(path=evidence, pointer=['rows', index, 'relocations'])))
    print(upsert_windows(entries, 'research/byte-windows/fp-serialization.json',
                         {source: sha(blob), evidence: sha((ROOT/evidence).read_bytes())}))


def main():
    parser = argparse.ArgumentParser()
    for flag in ('write', 'register', 'controls'):
        parser.add_argument('--' + flag, action='store_true')
    args = parser.parse_args()
    (ROOT/'work').mkdir(exist_ok=True)
    data = (ROOT/base['TARGET']).read_bytes()
    check(sha(data) == SHA, 'target digest')
    print('RE-005 #115', SHA)
    t = frame['Target'](data)
    built = build()
    built[OPTIONS], built['data'] = build(separate=True)
    rec, blob = report(t, built)
    for row in rec['rows']:
        print(row['start'], row['size'], 'raw', row['raw_equal_bytes'], 'non-reloc',
              row['equal_non_relocation_bytes'], 'candidates', len(row['matches']))
    print(rec['unwind'])
    print('same-crate prefix', rec['same_crate_prefix']['equal_non_relocation_bytes'])
    if args.controls:
        again = build()
        again[OPTIONS], again['data'] = build(separate=True)
        check(again == built, 'second build')
        size = build(default=True)
        check(size == 855, f'default control {size}')
        print('default import limit', size)
        rejected = 0
        for va in EDGES:
            body, _, rels, _ = built[va]
            for off in [0, len(body)-1] + [r['offset'] for r in rels]:
                bad = bytearray(t.body(va, len(body)))
                bad[off] ^= 1
                try:
                    validate(va, body, bad, rels)
                except ValueError:
                    rejected += 1
                    continue
                raise ValueError('accepted corruption')
        print('unwind corruptions rejected', frame['run_controls'](rec, t))
        print('two builds identical,', rejected, 'corruptions rejected')
    if args.write:
        (HERE/'records.json').write_text(json.dumps(rec, indent=2) + '\n', encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(blob)
    check(rec == json.loads((HERE/'records.json').read_text(encoding="utf-8")) and
          blob == (HERE/'bodies.bin').read_bytes(), 'committed outputs differ')
    if args.register:
        register(rec, blob)


if __name__ == '__main__':
    main()
