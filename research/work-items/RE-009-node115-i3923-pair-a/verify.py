#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""#3923. Place four ABCI Pc writers using only other FDEs as address witnesses."""
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
ROOT = ITEMS.parents[1]
WORK = ROOT / 'work/i3923-pair-a'
# Reuse the MIT Pc object reader, FDE decoder, xref recorder and rel32 arithmetic.
# The Exchange driver's main, forecasts and test inputs are never invoked.
reader = ITEMS / 'RE-010-node115-i3919-pair-a/verify.py'
spec = spec_from_file_location('pc_reader', reader)
pc = module_from_spec(spec)
spec.loader.exec_module(pc)
check, sha, read = pc.check, pc.sha, pc.read
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Outer S323, collector, neighboring JSON writer, Pc borrowed and owned.
CHAINS = [(0x2bbb8d0, 0x223a070, 0x2bbad80, 0x2bbb0b0, 0x2bbb250),
          (0x537f140, 0x52a53b0, 0x537ed90, 0x537ebf0, 0x537e940)]


def outside(packet, va):
    """Require a complete, independently compiled witness and recheck its call offsets."""
    folder = ITEMS / packet
    doc = json.loads((folder / 'records.json').read_bytes())
    row, = [r for r in doc['records'] if r['start'] == va]
    native = pc.body(va)
    offset = row.pop('source_offset')
    src = (folder / 'bodies.bin').read_bytes()[offset:offset+len(native)]
    # Repacking an unrelated entry shifts source_offset. Pin the selected record
    # and extracted bytes independently of its position in the archive.
    pc.pins[f'{packet}/records.json#{va:#x}'] = sha(json.dumps(row, sort_keys=True).encode())
    pc.pins[f'{packet}/bodies.bin#{va:#x}'] = sha(src)
    check(row['end'] == va + len(native) and sha(native) == row['target_body_sha256']
          and sha(src) == row['source_body_sha256']
          and not pc.residual(src, native, pc.mask(row['relocations'])), 'outside FDE')
    fields = {f['offset'] for f in row['relocations'] if f.get('type', f.get('kind')) == 4}
    direct = list(pc.calls(va).items())
    check(all(site + 1 - va in fields for site, _ in direct), 'outside call without PLT32')
    return direct


def keys(va):
    doc = json.loads(read(ITEMS / 'RE-004-i3908-p02g-order-core-pretty/windows.json'))
    row, = [r for r in doc['windows'] if r['start'] == va]
    src = row['source']
    fields = doc['relocations'][row['relocations']['pointer'][1]]
    native = pc.body(va)
    raw = read(ROOT / src['path'])[src['offset']:src['offset']+len(native)]
    check(va+len(native) == row['end'] and sha(raw) == src['body_sha256']
          and not pc.residual(raw, native, pc.mask(fields)), 'JSON writer')
    refs = {f['offset'] for f in fields if f['kind'] == 2}
    ops, result = pc.decode(native, va), {}
    for i, op in enumerate(ops):
        if op.mnemonic == 'lea' and op.op_str.startswith('rsi, [rip') and ops[i+2].op_str == 'edx, 1':
            check(op.address + op.disp_offset - va in refs, 'missing key PC32')
            addr = op.address + op.size + op.disp
            result['key:' + pc.region('.rodata', addr, 1).decode()] = addr
            pc.sites[hex(op.address)] = [hex(va), op.bytes.hex(), hex(addr)]
    check(list(result) == ['key:p', 'key:P', 'key:c'], 'three single-byte keys')
    return result


def archive(name):
    folder = ITEMS / ('RE-002-node115-' + name + '-link')
    doc = json.loads(read(folder / 'linked-comparison.json'))
    check(doc['target_sha256'] == SHA, 'helper archive target')
    blob = read(folder / 'linked-code.bin')
    return {int(r['id'].split('-')[-1], 16): (r, blob[r['offset']:r['offset']+r['length']])
            for r in doc['records']}


def signature(row):
    return row['length'], [(f['offset'], f['kind'], f['addend'], f['destination']) for f in row['fields']]


def partner(row, maps):
    matches = [a for a, candidate in maps.items() if signature(row) == signature(candidate)]
    check(len(matches) == 1, 'no unique header partner')
    return matches[0]


def destinations(enc):
    plans = {}
    maps = {a: row for a, (row, _) in enc.items() if 'write_map_len17h' in row['symbol']}
    check(len(maps) == 6, 'known map writers')
    for outer, seq, pretty, borrowed, owned in CHAINS:
        parent = outside('RE-009-i3923-abci-rmp-serde-wave9', outer)
        direct = outside('RE-002-i3929-rmp-map-seqs', seq)
        check(len(parent) == 6 and parent[-1][1] == seq and parent[2][1] == parent[4][1], 'S323')
        for i in (0, 1, 2, 4, 5):
            pc.witness(outer, *parent[i])
        for va in (borrowed, owned):
            j, = [i for i, (_, d) in enumerate(direct) if d == va]
            check(j >= 2, 'collector order')
            for edge in direct[j-2:j+1]:
                pc.witness(seq, *edge)
            array, uint = direct[j-2][1], direct[j-1][1]
            row = enc[array][0]
            # Paired header writers share all their outgoing call sites and targets.
            header = partner(row, maps)
            # Corrupt only the marker destination, leaving lengths and reserve sites intact.
            first, *rest = row['fields']
            check('Marker5to_u8' in first['name'], 'expected marker call')
            damaged = dict(row, fields=[dict(first, destination=first['destination'] + 1), *rest])
            try:
                partner(damaged, maps)
            except ValueError as error:
                check(str(error) == 'no unique header partner', 'unexpected rejection')
            else:
                raise ValueError('misdirected marker accepted')
            dest = dict(map_len=header, array_len=array, uint=uint)
            for a in (array, header):
                for f in enc[a][0]['fields']:
                    pc.witness(a, a + f['offset'] - 1, f['destination'])
            if va == borrowed:
                check((header, array) == (parent[0][1], parent[1][1]), 'outer disagrees')
                dest.update(str=parent[2][1], **keys(pretty))
            else:
                reserves = [f['destination'] for f in row['fields'] if 'do_reserve_and_handle' in f['name']]
                reserve, = set(reserves)
                check(len(reserves) == 3 and reserve in pc.calls(seq).values(), 'reserve references')
                for site, target in direct:
                    if target == reserve:
                        pc.witness(seq, site, target)
                dest['reserve'] = reserve
            plans[va] = dest
    return plans


def predict(obj, plans, archives):
    old = ITEMS / 'RE-002-node115-pc-field-writers'
    windows = json.loads(read(old / 'windows.json'))['windows']
    census = json.loads(read(old / 'census.json'))
    saved = read(old / 'bodies.bin')
    check(sha(saved) == census['bodies_sha256'] and census['target_sha256'] == SHA, 'prior evidence')
    writers, helpers = {}, {}
    for va, dest in plans.items():
        row, = [r for r in windows if r['start'] == va and r['component'] == 'abci']
        src = row['source']
        group, ix, field = row['relocations']['pointer']
        prior = census[group][ix]
        matches = [(s, b, rs) for s, (b, rs) in obj.items() if 'pc_types..Pc' in s and len(b) == src['length']]
        check(len({(b, tuple(rs)) for _, b, rs in matches}) == 1, 'ambiguous Pc aliases')
        sym, raw, rels = sorted(matches)[0]
        check(raw == saved[src['offset']:src['offset']+len(raw)] and sha(raw) == src['body_sha256']
              and va == prior['start'] and va+len(raw) == row['end'] == prior['end'], 'source extent')
        check([(o, k, a, 4) for o, k, a, _ in rels] ==
              [(f['offset'], f['kind'], f['addend'], f['width']) for f in prior[field]], 'RELA list')
        ops = {i.address+i.size-4: i for i in pc.decode(raw, 0)}
        for o, k, add, name in rels:
            op = ops[o]
            check(raw[o:o+4] == bytes(4) and add == -4 and
                  ((k == 4 and op.bytes[0] == 0xe8 and op.imm_size == 4) or
                   (k == 2 and op.mnemonic == 'lea' and op.disp_size == 4 and name.startswith('key:'))),
                  'nonzero or unexpected operand')
        for name in sorted({n for _, k, _, n in rels if k == 4}):
            role = pc.role(name)
            addr = dest[role]
            evidence, linked = archives[addr]
            symbol = evidence.get('symbol') or evidence['source_symbol']
            helper = pc.body(addr)
            check(name.split('17h')[0] == symbol.split('17h')[0] and linked == helper
                  and sha(linked) == evidence['sha256'], 'independent linked helper')
            b, rs = obj[name]
            skip = {i for o, *_ in rs for i in range(o, o+4)}
            diff = pc.residual(b, helper, skip) if len(b) == len(helper) else None
            check(diff in ([], None), 'unexplained helper differences')
            helpers[hex(addr)] = dict(role=role, archive=evidence['id'], fresh_sha256=sha(b),
                                      fresh_length=len(b), target_length=len(helper),
                                      fresh_rela_offsets=[o for o, *_ in rs], fresh_fixed_diffs=diff)
        writers[va] = (sym, raw, rels, pc.place(va, raw, rels, dest), row['target_body_sha256'])
    return writers, helpers


def placed_shard(writers):
    """Keep both Exchange rows and the full previous ABCI candidates."""
    folder = ITEMS / 'RE-002-node115-pc-field-writers'
    doc = json.loads((folder / 'windows.json').read_bytes())
    rows = doc['windows']
    check([w['component'] for w in rows] == ['abci']*4 + ['exchange']*2, 'Pc owners')
    prefix = HERE.relative_to(ROOT).as_posix()
    for i, (old, writer) in enumerate(zip(rows[:4], writers, strict=True)):
        check(old['start'] == int(writer['start'], 16) and old['end'] == old['start'] + writer['length']
              and old['target_body_sha256'] == writer['placed_sha256'], 'Pc writer identity')
        source = dict(path=prefix+'/linked-code.bin', encoding='binary', offset=writer['offset'],
                      length=writer['length'], body_sha256=writer['placed_sha256'])
        row = dict(old, source=source, prior_candidate=old, evidence=prefix+'/records.json',
                   label=old['label'].replace('qualified after writer inlining', 'all compiler fields placed'),
                   source_kind='Rust 1.95.0 ThinLTO Pc stand-in, unmodified rmp-serde 1.3.0. '
                               'Pc call and key addresses inferred from disjoint #115 functions.',
                   boundary_basis='Complete #115 .text FDE and complete compiler function, '
                                  'all eleven PC32 and PLT32 fields placed.')
        del row['relocations']
        rows[i] = row
    return (json.dumps(doc, indent=1, sort_keys=True) + '\n').encode()


def check_registry(registry, shard):
    old = ITEMS / 'RE-002-node115-pc-field-writers'
    paths = registry['shards']
    current = (HERE / 'windows.json').relative_to(ROOT).as_posix()
    original = (old / 'windows.json').relative_to(ROOT).as_posix()
    check('research/byte-windows/deps-pc-serialize.json' not in paths and
          paths.count(current) + paths.count(original) == 1, 'Pc registry selection')
    sources = [old / 'bodies.bin', old / 'census.json']
    if current in paths:
        check((HERE / 'windows.json').read_bytes() == shard, 'Pc placement shard')
        sources += [HERE / 'linked-code.bin', HERE / 'records.json']
    for path in sources:
        check(registry['evidence_sha256'][path.relative_to(ROOT).as_posix()] == sha(path.read_bytes()),
              'Pc registry evidence')


def verify():
    check(pc.SHA == SHA, 'wrong target')
    print(HERE.name, 'node #115', SHA)
    for path in (reader, ITEMS / 'RE-009-node115-abci-pc-stock-rmp/MANIFEST.sha256',
                 ITEMS / 'RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs'):
        read(path)
    obj = pc.objects(WORK / 'a')
    check(obj and obj == pc.objects(WORK / 'b'), 'different clean builds')
    enc = archive('rmp-encode')
    plans = destinations(enc)
    writers, helpers = predict(obj, plans, enc | archive('sort-reverse'))
    for a, frame in pc.frames.items():
        check(all(int(frame['end'], 16) <= va or int(a, 16) >= va + len(writer[1])
                  for va, writer in writers.items()), 'measured range overlaps witness')
    print('Two builds agree. Outside xrefs:', len(pc.sites), 'fully matched archived callees:', len(helpers))
    records, total, initial, calls, keys_placed = [], 0, 0, 0, 0
    for va, (sym, raw, rels, placed, expected) in writers.items():
        native = pc.body(va)
        check(sha(native) == expected and placed == native, 'placed body mismatch ' + hex(va))
        before = pc.residual(raw, native, set())
        mask = {j for o, *_ in rels for j in range(o, o+4)}
        check(len(mask) == 44 and not pc.residual(raw, native, mask), 'baseline')
        other, = [a for a in writers if a != va and len(writers[a][1]) == len(raw)]
        fields = []
        for off, kind, add, name in rels:
            role = pc.role(name)
            target, alt = plans[va][role], plans[other][role]
            for wrong in (target + 1, alt):
                check(pc.place(va, raw, rels, plans[va], (off, wrong)) != native, 'redirect accepted')
            check(pc.place(va, raw, [r for r in rels if r[0] != off], plans[va]) != native, 'omission')
            fields.append(dict(offset=off, kind=kind, addend=add, symbol=name, role=role,
                               destination=hex(target), rejected=hex(alt), rel32=placed[off:off+4].hex()))
            calls += kind == 4
            keys_placed += kind == 2
        for j in range(len(raw)):
            bad = bytearray(placed)
            bad[j] ^= 1
            check(bad != native, 'corrupted byte accepted')
        check(placed[1:] != native and placed[:-1] != native, 'truncation accepted')
        print(f'{va:#x}: raw {len(raw)-len(before)}/{len(raw)}, fixed {len(raw)-len(mask)}, '
              f'placed {len(placed)}/{len(native)}, no masks')
        records.append(dict(start=hex(va), length=len(raw), offset=total, symbol=sym, unplaced=raw.hex(),
                            unplaced_sha256=sha(raw), placed=placed.hex(), placed_sha256=sha(placed),
                            initial_differences=before, fields=fields, final_differences=[]))
        total += len(raw)
        initial += len(raw)-len(before)
    check((total, initial, calls, keys_placed) == (2166, 2009, 38, 6), 'denominator')
    for addr, h in helpers.items():
        if h['fresh_fixed_diffs'] is None:
            print(addr, h['role'], 'fresh/target unequal extents', h['fresh_length'], h['target_length'])
    print(f'{calls} calls, {keys_placed} keys. {initial} -> {total} equal bytes of {total}.')
    rejected = dict(marker=len(writers), redirect=calls+keys_placed, shift=calls+keys_placed, omit=calls+keys_placed,
                    flip=total, truncate=2*len(writers))
    print('Rejected', rejected)
    return dict(target_sha256=SHA, inputs=pc.pins, fdes=pc.frames, witnesses=pc.sites, helpers=helpers,
                writers=records, controls_rejected=rejected, total_bytes=total, raw_equal_before=initial,
                placed_equal_bytes=total, placed_equal_windows=len(writers), masked_only=0, unmatched=0)


if __name__ == '__main__':
    result = verify()
    blob = b''.join(bytes.fromhex(row['placed']) for row in result['writers'])
    result['linked_sha256'] = sha(blob)
    data = json.dumps(result, sort_keys=True, indent=1) + '\n'
    # Only for display across checkouts, after resolving the complete Rust symbols.
    data = re.sub(r'17h[0-9a-f]{16}E', '17h<hash>E', data)
    shard = placed_shard(result['writers'])
    check_registry(json.loads((ROOT / 'research/byte-windows.json').read_bytes()), shard)
    if sys.argv[1:] == ['--emit']:
        (WORK / 'windows.json').write_bytes(shard)
        (WORK / 'records.json').write_text(data)
        (WORK / 'linked-code.bin').write_bytes(blob)
    else:
        check(not sys.argv[1:] and data == (HERE / 'records.json').read_text(), 'record drift')
        check(blob == (HERE / 'linked-code.bin').read_bytes(), 'placed code drift')
    print('linked-code.bin', sha(blob))
    print('records.json', sha(data.encode()))
