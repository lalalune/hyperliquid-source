#!/usr/bin/env python3
"""Static holdout checks for two shlex Display tables and three REVM literals."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import shutil
import struct
import tempfile

import capstone
from capture import digest, encoded, read, relas, require, uc
from predict import HERE, ITEMS, SECRET, blind, boxed_peers, bp, messages, predict

SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'research/work-items/RE-009-i3910-dep-indirect-data/'
# Already registered at d006327f3146, and preserved here as evidence only.
PRIOR = {0x63f99a0: 'elf-data-core-dec24-w1-section-63f99a0'}


def check_inputs():
    paths = (HERE / 'INPUTS.sha256').read_text().splitlines()
    for line in paths:
        expected, path = line.split('  ')
        require(digest(Path(path).read_bytes()) == expected, 'changed input ' + path)
    obj = json.loads((HERE / 'compiler.json').read_bytes())
    source = Path('src/node115-db/vendor/revm-bytecode-41.0.0/src/eip7702.rs').read_bytes()
    inner = b'use core::fmt;\n' + source[source.index(b'/// EIP-7702 decode errors.'):]
    require(digest(inner) == obj['source_sha256'], 'enum input')
    prior = json.loads((ITEMS / 'RE-009-i3910-dep-relro/compiler.json').read_bytes())
    for role in ('borrow', 'boxed'):
        prior_trait = prior['supertraits'][role]
        emitted = obj['tables'][role]
        require(emitted['object'] == prior_trait['raw'] and sorted(map(int, emitted['fields']))
                == prior_trait['fields'], 'previous trait capture')
        require(emitted['parent'] == prior['records'][role]['raw'], 'previous Error table')
    return obj


def match_rela(data, slot, addend):
    require(data == struct.pack('<QQq', slot, 8, addend), 'dynamic RELA mismatch')


def compare(image, addresses, prediction):
    dynamic = {slot: (info, add) for slot, (_, info, add) in addresses.items()}
    physical, records, links = bytearray(), [], []

    def check_edge(slot, addend, kind):
        pos, _, _ = addresses[slot]
        captured = image.data[pos:pos + 24]
        match_rela(captured, slot, addend)
        links.append(dict(kind=kind, slot=slot, addend=addend, file_offset=pos, captured=captured.hex()))

    for item in prediction['data']:
        source = bytes.fromhex(item['raw'])
        va = item['address']
        section = item['section']
        actual = read(image, section, va, len(source))
        result = bp.compare_data(source, actual, item['relocations'], dynamic, va)
        require(result['raw_equal'], 'data byte mismatch')
        records.append(dict(role=item['role'], section=section, address=va, size=len(source),
                            prior=PRIOR.get(va), source_offset=None if va in PRIOR else len(physical),
                            source_sha256=digest(source), comparison=result,
                            target_sha256=digest(actual), relocations=item['relocations']))
        if va not in PRIOR:
            physical.extend(source)
        for r in item['relocations']:
            check_edge(va + r['offset'], r['addend'], 'Display method')
    # Direct incoming and parent method edges are tested only after the
    # prediction. The parent packet used preceding tables as witnesses.
    for i, role in enumerate(('borrow', 'boxed')):
        outer = prediction['traits']['parent_addresses'][role]
        inner = records[i]['address']
        require(inner + records[i]['size'] == outer, 'trait adjacency')
        check_edge(outer + 40, inner, 'Error to Display')
        for r in records[i]['relocations']:
            check_edge(outer + (32 if r['offset'] else 0), r['addend'], 'Error method')
    for table in sorted({x['pointer_table'] for x in prediction['messages']['paired']}):
        require(read(image, '.data.rel.ro', table, 24) == bytes(24), 'pointer vector file bytes')
        for i, row in enumerate(records[2:]):
            check_edge(table + 8*i, row['address'], 'REVM diagnostic')
    incoming = {r['address']: sorted(pos for pos, (_, info, add) in addresses.items()
                                    if info == 8 and add == r['address']) for r in records}
    for va, sites in incoming.items():
        require(sites == sorted(e['slot'] for e in links if e['addend'] == va), 'other incoming edges')
    return bytes(physical), records, links


def controls(image, obj, records, prediction, edges, addresses):
    def reject(action, message):
        try:
            action()
        except ValueError as error:
            require(message in str(error), 'unexpected rejection ' + str(error))
            return
        raise ValueError('accepted corruption ' + message)

    data_count = 0
    for row in records:
        va = row['address']
        captured = read(image, row['section'], va, row['size'])
        dyn = {k: (info, add) for k, (_, info, add) in addresses.items() if va <= k < va + row['size']}
        for off in range(row['size']):
            corrupt = bytearray(captured)
            corrupt[off] ^= 1
            def check_byte():
                check = bp.compare_data(captured, corrupt, row['relocations'], dyn, va)
                require(check['raw_equal'], 'changed byte')
            is_ptr = any(0 <= off - r['offset'] < 8 for r in row['relocations'])
            reject(check_byte, 'zero-filled' if is_ptr else 'changed byte')
            data_count += 1

    rela_count = 0
    for edge in edges:
        for index in range(24):
            damaged = bytearray.fromhex(edge['captured'])
            damaged[index] ^= 1
            reject(lambda: match_rela(damaged, edge['slot'], edge['addend']), 'dynamic RELA mismatch')
            rela_count += 1
    # Deliberately exchange two equal-length diagnostic strings.
    wrong = deepcopy(obj)
    strings = wrong['decoder']['strings']
    strings[0], strings[2] = strings[2], strings[0]
    view, pointers = blind(image, 0x5a)
    reject(lambda: messages(view, wrong), 'enum order')
    # Preserve parent/child equality in a 56-byte peer, but substitute a
    # different real destructor which has the same unplaced code.
    peer = next(p['parent'] for p in prediction['traits']['peers'] if p['same_layout'])
    other = next(p['drop'] for p in prediction['traits']['peers'] if p['size'] == 64 and
                 p['drop'] in prediction['traits']['drop_candidates'])
    pointers[peer] = pointers[peer - 32] = other
    parent = prediction['traits']['parent_addresses']['boxed']
    reject(lambda: boxed_peers(view, pointers, parent, obj), 'typed destructor disagreement')
    # A missing destructor slot on the boxed object must be caught even
    # though every corresponding byte on disk is zero.
    row = records[1]
    va = row['address']
    body = read(image, row['section'], va, row['size'])
    dyn = {k: (info, add) for k, (_, info, add) in addresses.items() if va <= k < va + row['size']}
    reject(lambda: bp.compare_data(body, body, row['relocations'][1:], dyn, va), 'every dynamic')
    return dict(data_flips=data_count, rela_flips=rela_count,
                structural=['equal-length diagnostic swap', 'different 56-byte peer destructor',
                            'omitted boxed drop relocation'])


def proposal(files, rows):
    evidence = PREFIX + 'records.json'
    out = dict(windows=[], data_windows=[], evidence_sha256={PREFIX + k: digest(v) for k, v in files.items()})
    for index, row in enumerate(rows):
        if row['prior']:
            continue
        role = row['role']
        title = {'borrow': 'Display supertrait of shlex QuoteError',
                 'boxed': 'Display supertrait of anyhow ErrorImpl<shlex::QuoteError>'}.get(
                     role, 'REVM Eip7702DecodeError::' + role + ' diagnostic')
        relocation = dict(path=evidence, pointer=['records', index, 'relocations']) if row['relocations'] else None
        basis = ('Entire Display object via Error +40 and disjoint method evidence' if relocation else
                 'Entire compiler literal with switch index, length and two independent pointer vectors')
        out['data_windows'].append(dict(
            id=f"node115-storage-dep-indirect-data-{row['address']:x}", component='storage',
            target='node115', dependency='vendored-crates', evidence=evidence, label=title,
            address=row['address'], section=row['section'], size=row['size'], boundary_basis=basis,
            source_kind='Rust 1.95.0 post-ThinLTO object from vendored sources', relocations=relocation,
            target_body_sha256=row['target_sha256'],
            source=dict(path=PREFIX + 'data.bin', encoding='binary', offset=row['source_offset'],
                        length=row['size'], body_sha256=row['source_sha256'])))
    return out


def registry_check(files, additions):
    # Use a scratch copy for load_coverage. Never change the checkout.
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        for path in ('provenance/artifacts.json', uc.TARGET):
            dst = root / path
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, dst)
        (root / PREFIX).mkdir(parents=True)
        for name, raw in files.items():
            (root / PREFIX / name).write_bytes(raw)
        document = dict(schema_version=1, targets={'node115': dict(path=uc.TARGET, sha256=SHA256)}, **additions)
        (root / 'candidate.json').write_bytes(encoded(document))
        result = bp.load_coverage(root, 'candidate.json', [{'id': 'storage', 'artifact': 'node115'}])
        totals = result['data_totals']['node115']
        require(totals['bytes'] == totals['raw_equal_bytes'] == 124 and
                totals['relocation_bytes'] == 16 and totals['raw_equal_windows'] == 4, 'isolated registry')
        print('isolated registry', totals)


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--registry', action='store_true', help='run load_coverage in temporary scratch space')
    ap.add_argument('--proposal', type=Path, help='emit the proposed data rows outside the checkout')
    args = ap.parse_args()
    require(uc.SHA256 == SHA256, 'wrong target')
    image = uc.load_target()
    print('static #115', SHA256, 'Capstone', capstone.__version__)
    obj = check_inputs()
    predictions = predict(*blind(image, 0x55), obj)
    require(predictions == predict(*blind(image, 0xcc), obj), 'poison changed a prediction')
    print('equal predictions with 0x55 and 0xcc', digest(encoded(predictions)))
    entries = relas(image)
    hidden_relas = sum(any(lo <= k < lo + n for _, lo, n in SECRET) for k in entries)
    print('hidden object bytes', sum(n for _, _, n in SECRET), 'hidden ELF64 RELAs', hidden_relas)
    data, rows, edges = compare(image, entries, predictions)
    tests = controls(image, obj, rows, predictions, edges, entries)
    report = dict(node_sha256=SHA256, compiler_sha256=digest((HERE / 'compiler.json').read_bytes()),
                  prediction=predictions, records=rows, checked_relas=edges, controls=tests)
    files = {'records.json': encoded(report), 'data.bin': data}
    for name, raw in files.items():
        if args.write:
            (HERE / name).write_bytes(raw)
        require((HERE / name).read_bytes() == raw, 'replay differs ' + name)
    for row in rows:
        print(hex(row['address']), row['role'], row['size'], 'bytes raw equal,',
              row['comparison']['relocation_bytes'], 'pointer bytes', row['prior'] or 'proposed')
    for role, row in predictions['traits']['methods'].items():
        result = row['comparison']
        print('witness', role, hex(row['address']), result['raw_equal_bytes'], '/', result['bytes'],
              'raw equal,', result['equal_non_relocation_bytes'], 'outside fields')
    print('rejected', tests)
    result = proposal(files, rows)
    if args.proposal:
        args.proposal.write_bytes(encoded(result))
    if args.registry:
        registry_check(files, result)
    print('PASS', len(rows), 'checked,', len(result['data_windows']), 'proposed,', len(data),
          'new bytes,', len(edges), 'complete RELA checks')


if __name__ == '__main__':
    main()
