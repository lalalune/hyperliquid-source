#!/usr/bin/env python3
"""Offline replay, independent field placement and adversarial comparisons, node #115."""
import argparse
from copy import deepcopy
from itertools import permutations
import json
from pathlib import Path
import struct

import capstone
from placement import (COLLECT, HIDDEN, MD, SIZE, START, censored, digest_file,
                       mask, once, predict, read, require, resolve, section, sha, source_check, uc,
                       witnesses, image_refs)
import byte_progress as bp

HERE = Path(__file__).resolve().parent
ROOT = 'research/work-items/RE-009-i3910-dep-archive-callee/'
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NAMES = {
    '.rodata': 'five-way wire transaction dispatch table',
    '.eh_frame': 'FDE for wire to signed envelope conversion',
    '.eh_frame_hdr': 'sorted frame lookup for wire to signed envelope conversion',
    '.gcc_except_table': 'exception table for wire to signed envelope conversion',
}


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def erase(raw, fields):
    out = bytearray(raw)
    for field in fields:
        off = field['offset']
        out[off:off + 4] = bytes(4)
    return bytes(out)


def permutation_proof(template, prepared, records):
    """Deliberately receives no target bytes, raw call destinations or target digest."""
    setters = records['relocations']
    require(len(setters) == len(records['aliases']) == 5, 'five setter instances')
    require(erase(prepared, setters) == prepared, 'unfilled PLT32 operands')
    distinct = set()
    for assignment in permutations(records['aliases']):
        trial = bytearray(prepared)
        for field, address in zip(setters, assignment):
            pos = field['offset']
            require(field in template['relocations'] and field['kind'] == 4, 'real PLT32 field')
            struct.pack_into('<i', trial, pos, address + field['addend'] - START - pos)
        distinct.add(bytes(trial))
        require(erase(trial, setters) == prepared, 'permutation survived erasure')
    require(len(distinct) == 120, 'all assignments must differ before erasure')
    # Test any claim that the linked order carries over on the *typed*
    # initializers, whose identities are known without the held-out calls.
    names = [n for n in records['selected_helpers'] if 'OnceLock' in n]
    name_role = {n: records['initializers'][records['selected_helpers'][n]]['role'] for n in names}
    def ordering(key):
        return [name_role[n] for n in sorted(names, key=key)]
    order = {
        'probe_function': ordering(lambda n: template['helpers'][n]['linked_va']),
        'node_function': ordering(lambda n: records['selected_helpers'][n]),
        'probe_table': ordering(lambda n: template['vtables'][n]['va']),
        'node_table': ordering(lambda n: records['initializers'][records['selected_helpers'][n]]['table']),
    }
    require(order['probe_function'] != order['node_function'] and
            order['probe_table'] != order['node_table'], 'ordering control stopped discriminating')
    return dict(distinct_before_erasure=len(distinct), distinct_after_erasure=1,
                erased_sha256=sha(prepared), typed_order_control=order)


def compare_code(raw, prepared, records):
    for field in records['placements']:
        at = field['offset']
        require(resolve(raw, START, at) == field['target'], 'wrong placed operand')
    require(erase(raw, records['relocations']) == prepared, 'difference outside the five aliases')
    return bp.compare(prepared, raw, records['relocations'])


def observe_setters(raw, records):
    # Observation only. Never choose any assignment as the placed source.
    seen = [{'offset': field['offset'], 'observed': resolve(raw, START, field['offset'])}
            for field in records['relocations']]
    require(sorted(item['observed'] for item in seen) == records['aliases'], 'not a setter permutation')
    return seen


def compare_data(image, parts, dynamic):
    data = bytearray()
    rows = []
    for name, (va, source) in parts.items():
        require(HIDDEN[name] == (va, len(source)), 'unexpected holdout extent')
        observed = read(image, name, va, len(source))
        result = bp.compare_data(source, observed, [], dynamic, va)
        require(result['raw_equal'], 'data mismatch ' + name)
        rows.append(dict(section=name, address=va, size=len(source), offset=len(data), sha256=sha(source)))
        data.extend(source)
    return bytes(data), rows


def negative_controls(image, raw, prepared, parts, records, template, dynamic):
    outcomes = []

    def reject(label, action, expected):
        try:
            action()
        except ValueError as error:
            require(expected in str(error), 'unexpected failure ' + str(error))
            outcomes.append(dict(control=label, rejected=str(error)))
        else:
            raise ValueError('accepted bad ' + label)

    def flip(code, index):
        changed = bytearray(code)
        changed[index] ^= 1
        return bytes(changed)

    reject('non-field opcode', lambda: compare_code(flip(raw, 0), prepared, records), 'outside')
    reject('wrong authorization converter',
           lambda: compare_code(flip(raw, 0x415), prepared, records), 'operand')
    misplaced = deepcopy(template)
    misplaced['relocations'][0]['offset'] += 1
    reject('shifted PC32', lambda: source_check(misplaced), 'link mask')
    # Swapping two real targets preserves the set of calls but loses the typed hash roles.
    switched = bytearray(raw)
    a, b = [r['offset'] for r in records['placements'] if r['target'] in records['initializers']][:2]
    for pos, other in ((a, b), (b, a)):
        struct.pack_into('<i', switched, pos, resolve(raw, START, other) - START - pos - 4)
    reject('swapped hash initializers', lambda: compare_code(switched, prepared, records), 'operand')
    repeated = bytearray(raw)
    a, b = [r['offset'] for r in records['relocations']][:2]
    struct.pack_into('<i', repeated, a, resolve(raw, START, b) - START - a - 4)
    # An ordinary masked comparison alone cannot catch this damage.
    require(compare_code(repeated, prepared, records)['relocation_qualified'], 'masked alias control')
    reject('duplicated setter', lambda: observe_setters(repeated, records), 'setter permutation')
    for section_name, pos, label in [
        ('.rodata', 4, 'wrong switch arm'), ('.eh_frame', 22, 'damaged CFI'),
        ('.eh_frame', 17, 'wrong LSDA pointer'), ('.gcc_except_table', 8, 'damaged call site'),
        ('.eh_frame_hdr', 4, 'wrong header pointer'),
    ]:
        damaged = dict(parts)
        va, code = damaged[section_name]
        damaged[section_name] = va, flip(code, pos)
        reject(label, lambda: compare_data(image, damaged, dynamic), 'data mismatch')
    extra = {**dynamic, parts['.rodata'][0]: (8, START)}
    reject('unexpected dynamic relocation', lambda: compare_data(image, parts, extra), 'every dynamic')
    view = censored(image, 0)
    pointers, imports, plt = image_refs(view)
    got = records['collector_and_inverse']['got']
    reject('wrong collector GOT addend',
           lambda: witnesses(view, template, {**pointers, got: START + 1}, imports, plt), 'GOT target')
    _, reverse, _ = witnesses(view, template, pointers, imports, plt)
    vt = records['initializers'][records['aliases'][0]]['table']
    bad = dict(pointers)
    bad[vt + 24] = next(row['entries'][0] for row in records['initializers'].values() if row['role'] != 'set')
    reject('setter vtable calls hash callback',
           lambda: once(view, template, reverse, records['candidate_sets'], records['external_edges'], bad),
           'callback code')
    bad_loc = deepcopy(template)
    bad_loc['location'] = flip(bytes.fromhex(template['location']), 16).hex()
    reject('diagnostic line number', lambda: witnesses(view, bad_loc, pointers, imports, plt),
           'source location')
    return outcomes


def compare_builds(build, raw):
    results = {}
    for mode in ['baseline', 'input', 'pair']:
        compiled = build[mode]
        obj = bytes.fromhex(compiled['object'])
        linked = bytes.fromhex(compiled['linked'])
        insns = source_check(compiled)
        row = dict(size=len(obj), instructions=len(insns), calls=sum(i.mnemonic == 'call' for i in insns),
                   object_sha256=sha(obj), linked_sha256=sha(linked), fields=len(mask(compiled)))
        if len(obj) == SIZE:
            row['object_comparison'] = bp.compare(obj, raw, compiled['relocations'])
            row['linked_comparison'] = bp.compare(linked, raw, compiled['relocations'])
        results[mode] = row
    require(results['baseline']['size'] == 5781, 'same-lock baseline extent')
    wrong = results['input']['object_comparison']
    require(not wrong['relocation_qualified'] and len(wrong['non_relocation_difference_offsets']) == 75,
            'single moved field must fail')
    require(results['pair']['object_comparison']['relocation_qualified'], 'object comparison')
    return results


def register(files, records):
    pinned = {ROOT + key: sha(files[key]) for key in ['records.json', 'placed.bin', 'data.bin']}
    evidence = ROOT + 'records.json'

    def common(name, label, path, offset, size, target_digest, basis):
        return dict(id='node115-evm-archive-wire-' + name, component='evm', target='node115',
                    label=label, source_kind='First-party Rust conversion using alloy-consensus 2.1.1',
                    boundary_basis=basis, evidence=evidence, target_body_sha256=target_digest,
                    relocations=None, source=dict(path=ROOT + path, encoding='binary',
                    offset=offset, length=size, body_sha256=sha(files[path][offset:offset + size])))

    item = common('176d6c0', 'HyperEVM archived transaction wire to signed Alloy envelope (0x176d6c0)',
                  'placed.bin', 0, SIZE, records['target_sha256'],
                  'Complete node #115 FDE and Rust STT_FUNC with 67 of 72 fields independently placed. '
                  'Five PLT32 setter aliases remain masked.')
    item.update(start=START, end=START + SIZE, relocations=dict(path=evidence, pointer=['relocations']))
    data = []
    for row in records['data']:
        label = NAMES[row['section']]
        window = common(f"data-{row['address']:x}", 'HyperEVM ' + label, 'data.bin', row['offset'],
                        row['size'], row['sha256'], 'Rust object and disjoint neighbors bound the ' + label)
        window.update(section=row['section'], address=row['address'], size=row['size'])
        data.append(window)
    return dict(windows=[item], data_windows=data, evidence_sha256=pinned)


def edge_listing(template, raw, records):
    """A reviewable instruction-to-RELA map, computed only after the comparison."""
    fields = {r['offset']: r for r in template['relocations']}
    bound = {r['offset']: r['target'] for r in records['placements']}
    lines = ['instruction_va\tinstruction\tfield_offset\tkind\tpredicted_va\tobserved_va\tobject_symbol']
    for ins in MD.disasm(raw, START):
        begin = ins.address - START
        offset = begin + ins.size - 4
        if offset in fields:
            row = fields.pop(offset)
            require(ins.size >= 5, 'field outside instruction')
            observed = resolve(raw, START, offset)
            pred = hex(bound[offset]) if offset in bound else 'masked'
            lines.append('\t'.join([hex(ins.address), ins.mnemonic + ' ' + ins.op_str, hex(offset),
                                    str(row['kind']), pred, hex(observed), row['object_symbol']]))
    require(not fields, 'missing instruction for field')
    return ('\n'.join(lines) + '\n').encode()


def verify():
    require(uc.SHA256 == NODE, 'wrong node')
    image = uc.load_target()
    build = json.loads((HERE / 'build.json').read_bytes())
    template = build['pair']
    prepared, data, records = predict(censored(image, 0), template)
    require((prepared, data, records) == predict(censored(image, 0xcc), template),
            'prediction changed with hidden bytes')
    records['permutations'] = permutation_proof(template, prepared, records)
    # From this point forward the comparison can read the measured windows.
    raw = image.body(START, SIZE)
    frame = image.frame(START)
    require(frame['range'] == SIZE and frame['cie'] == bytes.fromhex(template['cie']) and
            frame['personality'] == template['personality'] and frame['lsda'] == data['.gcc_except_table'][1]
            and frame['cfa'] == uc.trimmed(bytes.fromhex(template['cfa']))
            and frame['sites'] == records['metadata']['sites'], 'frame comparison')
    records['node_sha256'] = NODE
    records['start'], records['end'] = START, START + SIZE
    records['target_sha256'], records['source_sha256'] = sha(raw), sha(prepared)
    records['placed_comparison'] = compare_code(raw, prepared, records)
    records['observed_setters'] = observe_setters(raw, records)
    records['builds'] = compare_builds(build, raw)
    prior = digest_file(COLLECT, '44a2b52e5967c96b30d954644debf5464840b1d9c54aa57f4992fc29dd328134')
    require(prior[1485:1485 + 427] == image.body(records['collector_and_inverse']['caller'], 427),
            'prior collector drift')
    dynamic = {slot: (info & 0xffffffff, add) for slot, info, add in
               struct.iter_unpack('<QQq', section(image, '.rela.dyn'))}
    blob, records['data'] = compare_data(image, data, dynamic)
    records['controls'] = negative_controls(image, raw, prepared, data, records, template, dynamic)
    files = {'placed.bin': prepared, 'records.json': encode(records), 'data.bin': blob}
    files['edges.tsv'] = edge_listing(template, raw, records)
    return files, records


if __name__ == '__main__':
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--write', action='store_true', help='regenerate the packet outputs')
    parser.add_argument('--proposal', type=Path, help='emit proposed records into scratch only')
    args = parser.parse_args()
    results, detail = verify()
    for path, content in results.items():
        if args.write:
            (HERE / path).write_bytes(content)
        require((HERE / path).read_bytes() == content, 'replay differs ' + path)
    if args.proposal:
        args.proposal.write_bytes(encode(register(results, detail)))
    print('static node #115', NODE, 'capstone', capstone.__version__)
    for mode, summary in detail['builds'].items():
        print(mode, summary['size'], 'bytes', summary['instructions'], 'instructions', summary['calls'], 'calls')
        for label in ['object_comparison', 'linked_comparison']:
            if label in summary:
                row = summary[label]
                print(' ', label, row['raw_equal_bytes'], 'raw equal,',
                      row['equal_non_relocation_bytes'], '/', row['non_relocation_bytes'], 'outside fields')
    print('two censored predictions agree,', len(detail['selected_helpers']), 'resolved helpers')
    print(len(detail['placements']), 'placements,', len(detail['relocations']), 'masked setter aliases')
    print('setter permutations', detail['permutations']['distinct_before_erasure'], '=>',
          detail['permutations']['distinct_after_erasure'], 'erased candidate')
    print('placed', detail['placed_comparison']['raw_equal_bytes'], '/', SIZE, 'raw equal')
    for record in detail['data']:
        print(record['section'], hex(record['address']), record['size'], 'raw equal')
    print(len(detail['controls']), 'corruptions rejected')
    print('replay OK')
