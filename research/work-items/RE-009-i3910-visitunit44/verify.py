"""Replay both redactions, then score against the authenticated image."""
import argparse
from collections import Counter
import json
from pathlib import Path

from blind import HERE, SITES, TARGET, WITHHOLD, body, digest, disp, elf, load_image, need
from forecast import Masked, both, census, place, solve
from object import PACKET, encode, frame
from byte_progress import compare

BASE = 'c295616751a1ad74f1c2441cd8f9eb0902e19035'
PREFIX = Path('research/work-items/RE-009-i3910-visitunit44')
FREEZE = '3a9e1d512fdfa990ddf2bfece0d2cd44bd483a0f0ac430bd17eed7808dac8c67'
INPUTS = '626423deb8d4564fce1abe0abd2511c88df075d221af99470c5b037462d16107'
OLD = '808dfd9b5174d6cdf02064078a25f8a68c544ad1027654ed0cfaff15922edb3f'
BASIS = {
    'parent': 'Repeated UsdcNtl from pvs and BolePool.mbs with neighboring descriptors',
    'reserve': 'Spot key methods, typed order_ntl and max_px, and a unique 8/8/48 gap',
    'limits': 'Four u64 fields, one nonzero reader, and a separate usize used by Hip3State',
    'backstop': 'Named mode, option, f64 and usize with disjoint Hip3 reuse',
    'usdc_ntl': 'Shared unsigned amount and Usdc marker from three exterior quantity visitors',
}


def pins(name, expected, root):
    data = (HERE / name).read_bytes()
    need(digest(data) == expected, 'pin set ' + name)
    for line in data.decode().splitlines():
        sha, path = line.split('  ')
        need(digest((root / path).read_bytes()) == sha, 'input ' + path)


def reject(fn, reason):
    try:
        fn()
    except ValueError as err:
        need(str(err) == reason, 'unexpected rejection ' + str(err))
    else:
        raise ValueError('unexpected acceptance ' + reason)


def secondary_checks():
    # Confirmation only. These checks were added after comparison and never
    # participate in the frozen forecast or in computing the 19 operands.
    from wire import arm
    v = Masked(load_image(0xab))
    p = 0x5677610
    v.check(p, p+197, 'test ebp, ebp')
    v.edge(p, p+199, p+215, 'je')
    v.check(p, p+201, 'cmp ebp, 1')
    v.edge(p, p+204, p+224, 'jne')
    for off, label in [(215, 'e'), (206, 'x'), (224, 'd')]:
        v.key(p, p+off, label)
    v.check(p, p+231, 'mov edx, 1')
    v.edge(p, p+239, 0x57cf860)
    v.edge(0x4514e70, 0x4514e70, 0x2f404c0, 'jmp')
    p = 0x2f404c0
    for off, operation in [(134, 'cmp al, 0xc0'), (138, 'mov qword ptr [rbx + 8], 0'),
                           (174, 'mov qword ptr [rbx + 8], 1'),
                           (182, 'movsd qword ptr [rbx + 0x10], xmm0')]:
        v.check(p, p+off, operation)
    v.edge(p, p+136, p+148, 'jne')
    v.edge(p, p+157, 0x46f3cb0)
    v.edge(0x46f3cb0, 0x46f3cb0+137, 0x64e2228)
    v.key(0x46f3cb0, 0x46f3cb0+297, 'invalid Duration')
    v.check(0x46f3cb0, 0x46f3cb0+304, 'mov edx, 0x10')
    for off in (159, 220):
        v.edge(0x5b065e0, 0x5b065e0+off, 0x57d00b0)
    v.edge(0x58de770, 0x58de770+147, 0x5093e30)
    v.check(0x5093e30, 0x5093e30+11, 'mov rbx, rcx')
    v.check(0x5093e30, 0x5093e30+70, 'mov rdi, qword ptr [rbx]')
    v.edge(0x5093e30, 0x5093e30+80, 0x4dfe400)
    v.check(0x4dfe400, 0x4dfe400+6, 'cmp rdi, 0x2710')
    v.edge(0x4dfe400, 0x4dfe400+13, 0x4dfe400+189, 'jb')
    v.check(0x4dfe400, 0x4dfe400+51, 'mul r8')
    v.key(0x4dfe400, 0x4dfe400+34, ''.join(f'{n:02}' for n in range(100)))
    p = 0x32fb020
    for off, label in [(6383, 'num'), (6314, 'denom'), (6337, 'decay_duration'),
                       (6406, 'last_sample_time'), (6360, 'n_samples')]:
        v.key(p, p+off, label)
    arm(v, p, 545, 552, 2, 'decay_duration', 0x46f3cb0)
    arm(v, p, 545, 552, 4, 'n_samples', 0x64dfeb0)
    for off, target in [(5123, 0x64e2228), (5641, 0x64e2228), (5701, 0x46f3cb0),
                        (5760, 0x2f3fc00), (6520, 0x64dfeb0)]:
        v.edge(p, p+off, target)
    print('secondary checks e/x/d, optional Duration, unsigned writers and EMA', digest(encode(v.evidence())))


def negatives(objects):
    v = Masked(load_image(0x7f))
    for a in WITHHOLD:
        reject(lambda: v.instructions(a), 'erased or absent FDE')
    vt, refs = census(v.elf)
    solved, _ = solve(v, objects, vt, refs)
    amounts, risk = solved['amounts'], solved['risk']
    missed = []
    for p, reason in [(amounts['ntl'], 'reserve order'), (risk['nonzero'], 'nonzero'),
                      (risk['option'], 'backstop prefix')]:
        need(p not in refs, 'expected gap')
        # Simulate an extra reference at a real exterior caller.
        changed = dict(refs)
        changed[p] = [(0x430a090, 12)]
        reject(lambda: solve(v, objects, vt, changed), reason)
        missed.append([hex(p), 'occupied', reason])
    for p in [amounts['usdc_ntl'], amounts['float'], amounts['usdc_tag'], risk['count'],
              risk['unsigned'], risk['float']]:
        changed = dict(refs)
        del changed[p]
        reject(lambda: solve(v, objects, vt, changed), 'missing disjoint LEA')
        missed.append([hex(p), 'removed LEA', 'missing disjoint LEA'])
    # Replace the Spot descriptor with a different live 8-byte peer.
    changed = dict(vt)
    spot = amounts['spot']
    changed[spot] = vt[amounts['float']]
    reject(lambda: solve(v, objects, changed, refs), 'spot key methods')
    missed.append([hex(spot), 'swapped 8 byte receiver', 'spot key methods'])
    return dict(denied=list(map(hex, WITHHOLD)), mutations=missed)


def same(candidate, target):
    need(compare(candidate, target, [])['raw_equal'], 'raw bytes')


def reveal(plan, previous, objects, controls):
    old = json.loads((PACKET / 'comparison.json').read_bytes())
    need(old['target_sha256'] == TARGET == plan['target'], 'target')
    packed = (PACKET / 'placed.bin').read_bytes()
    models = json.loads((PACKET / 'sections.json').read_bytes())['models']
    image = elf.load_target()
    need(digest(image.data) == TARGET, 'target SHA')
    # No other bodies are scored. Keep the unrelated two visitors excluded.
    for a in WITHHOLD.keys() - SITES.keys():
        image.fdes.pop(a)
        k = image._offset('.text', a)
        n = WITHHOLD[a]
        image.data = image.data[:k] + bytes(n) + image.data[k+n:]
    out, records, totals = bytearray(), [], Counter()
    for prediction, prior, a in zip(plan['rows'], previous, SITES, strict=True):
        n = SITES[a]
        need(a == prior['start'] == prediction['start'] and a+n == prior['end'] == image.fdes[a]['end']
             and prior['component'] == 'abci' and prior['target'] == 'node115', 'scope')
        key, family = prediction['key'], prediction['family']
        row = objects[family]['callers'][key]
        comp = bytes.fromhex(row['body'])
        original = models[str(row['earlier_model'])]
        need(comp.hex() == original['body'] and len(comp) == n and
             digest(comp) == prior['prior_candidate']['source']['body_sha256'], 'unlinked source')
        p, index, sub = prior['relocations']['pointer']
        need(prior['evidence'] == prior['relocations']['path'] == str(PACKET / 'comparison.json')
             and (p, sub) == ('records', 'residual'), 'predecessor evidence')
        then = old[p][index]
        src = prior['source']
        need(then['start'] == a and then['end'] == a+n and then['compiler_sha256'] == digest(comp)
             and src['length'] == n and src['encoding'] == 'binary' and src['path'] == str(PACKET / 'placed.bin')
             and src['offset'] == then['placed_offset'], 'predecessor extent')
        old_code = packed[src['offset']:src['offset']+n]
        target = body(image, a)
        need(digest(old_code) == src['body_sha256'] == then['placed_sha256'] and
             digest(target) == prior['target_body_sha256'] == then['target_sha256'], 'predecessor hashes')
        old_measure = compare(old_code, target, then[sub])
        need(old_measure == then['measure'] and old_measure['relocation_qualified'], 'predecessor comparison')
        masks = {f['offset'] for f in then[sub]}
        need(then[sub] == [f for f in original['fields'] if f['offset'] in masks], 'old field subset')
        layout = frame(image.frame(a))
        need(layout == row['frame'] == then['frame'] == original['frame'] and
             layout['range'] == n and layout['lsda'] is layout['types'] is layout['personality'] is None,
             'unwind range, CIE, CFA or LSDA')
        mapping = {f['role']: f['value'] for f in prediction['fields']}
        code = place(a, row, mapping)
        need(digest(code) == prediction['sha256'], 'frozen placement')
        same(code, target)
        first = place(a, row, {f['role']: h['predicted']
                               for f, h in zip(row['fields'], then['fields'], strict=True)})
        need(digest(first) == then['predicted_sha256'] and first != target, 'earlier negative')
        fields = []
        for f, forecast, before in zip(row['fields'], prediction['fields'], then['fields'], strict=True):
            pos = f['offset']
            got, predicted = disp(target, a, pos), forecast['value']
            need(forecast['offset'] == pos == before['offset'] and f['role'] == forecast['role']
                 and predicted == got == before['observed'] and before['equal'] == (got == before['predicted']),
                 'relocation result')
            need(old_code[pos:pos+4] == (bytes(4) if pos in masks else code[pos:pos+4]), 'old placement')
            fields.append(dict(**f, predicted=predicted, observed=got, equal=True, prior_forecast=before,
                               newly_placed=pos in masks))
            totals['table' if f['kind'] == 2 else 'group'] += 1
            totals['prior_wrong'] += int(not before['equal'])
            totals['new_fields'] += int(pos in masks)
            for bit in range(32):
                j = pos + bit//8
                altered = code[:j] + bytes([code[j] ^ (1 << (bit % 8))]) + code[j+1:]
                reject(lambda: same(altered, target), 'raw bytes')
                totals['operand_bit_controls'] += 1
        for j in range(n):
            altered = code[:j] + bytes([code[j] ^ 1]) + code[j+1:]
            reject(lambda: same(altered, target), 'raw bytes')
            totals['byte_controls'] += 1
        # Use real competing tables, including the identical-method scalar and marker choices.
        rivals = []
        for f in fields:
            alternate = {f['prior_forecast']['predicted']} - {f['predicted']}
            if key in ('limits', 'backstop') and f['role'] == 'count':
                alternate.add(next(x['value'] for r in plan['rows'] if r['key'] == 'limits'
                                   for x in r['fields'] if x['role'] == 'unsigned'))
            if key == 'usdc_ntl' and f['role'] == 'unsigned':
                alternate.add(0x6484d08)
            if key == 'reserve' and f['role'] == 'spot':
                alternate.add(0x6474070)
            for t in sorted(alternate):
                rejected = place(a, row, {**mapping, f['role']: t})
                reject(lambda: same(rejected, target), 'raw bytes')
                rivals.append(dict(role=f['role'], alternate=t, result=compare(rejected, target, [])))
                totals['alternate_controls'] += 1
        measure = compare(code, target, [])
        records.append(dict(start=a, end=a+n, key=key, basis=BASIS[key], frame=layout,
                            fde=image.fdes[a], compiler_sha256=digest(comp), target_sha256=digest(target),
                            placed_offset=len(out), placed_sha256=digest(code), fields=fields,
                            compiler_measure=compare(comp, target, row['fields']), measure=measure,
                            prior_measure=old_measure, prior_forecast_measure=compare(first, target, []),
                            residual=[], alternatives=rivals))
        out.extend(code)
        totals.update(frames=1, size=n, prior_raw_equal=old_measure['raw_equal_bytes'],
                      raw_equal=measure['raw_equal_bytes'], new_mask_bytes=measure['relocation_bytes'])
        print(f"{a:#x} {key} {old_measure['raw_equal_bytes']} -> {n}/{n} raw, "
              f"{len(masks)} new, {len(fields)} operands, CIE+CFA equal, no LSDA")
    need([totals[k] for k in ('frames', 'size', 'prior_raw_equal', 'raw_equal', 'new_mask_bytes',
                              'table', 'group', 'new_fields', 'prior_wrong', 'operand_bit_controls',
                              'byte_controls')] == [5, 848, 804, 848, 0, 14, 5, 11, 8, 608, 848], 'coverage')
    return dict(target_sha256=TARGET, base=BASE, inputs_sha256=INPUTS, previous_sha256=OLD,
                frozen_sha256=FREEZE, controls=controls, records=records, totals=dict(totals)), bytes(out)


def propose(report, prior):
    windows = []
    for row, old in zip(report['records'], prior, strict=True):
        current = dict(old, prior_candidate=old, evidence=str(PREFIX / 'comparison.json'),
                       source=dict(encoding='binary', path=str(PREFIX / 'placed.bin'),
                                   offset=row['placed_offset'], length=row['end']-row['start'],
                                   body_sha256=row['placed_sha256']),
                       source_kind='Independent Rust 1.95.0 typed checkpoint visitor with PC32 and PLT32 placement',
                       boundary_basis='Full compiler STT_FUNC and #115 FDE with equal CIE and CFA. '
                                      'Retrospective placement with five entire callers redacted. ' + row['basis'] + '.')
        del current['relocations']
        windows.append(current)
    names = ['placed.bin', 'forecast.json', 'exterior.json', 'comparison.json', 'previous.json',
             'objects.json', 'types.rs', 'FREEZE.sha256', 'INPUTS.sha256']
    return dict(windows=windows, data_windows=[],
                evidence_sha256={str(PREFIX / k): digest((HERE / k).read_bytes()) for k in names})


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--save', action='store_true')
    parser.add_argument('--registry', type=Path)
    parser.add_argument('--propose', type=Path)
    args = parser.parse_args()
    pins('FREEZE.sha256', FREEZE, HERE)
    plan, exterior = both()
    for k, obj in [('forecast', plan), ('exterior', exterior)]:
        need((HERE / (k+'.json')).read_bytes() == encode(obj), k + ' drift')
    objects = json.loads((HERE / 'objects.json').read_bytes())
    controls = negatives(objects)
    print('frozen', FREEZE, 'two fills, denied', len(controls['denied']), 'mutations', len(controls['mutations']))
    pins('INPUTS.sha256', INPUTS, Path.cwd())
    secondary_checks()
    old = (HERE / 'previous.json').read_bytes()
    need(digest(old) == OLD, 'base records')
    prior = json.loads(old)
    report, data = reveal(plan, prior, objects, controls)
    for name, content in [('comparison.json', encode(report)), ('placed.bin', data)]:
        path = HERE / name
        if args.save:
            with path.open('xb') as out:
                out.write(content)
        need(path.read_bytes() == content, name + ' drift')
        print(name, digest(content))
    result = propose(report, prior)
    if args.registry:
        registry = json.loads(args.registry.read_bytes())['windows']
        rows = sorted([r for r in registry if r['start'] in SITES], key=lambda r: r['start'])
        need(rows in (prior, result['windows']), 'registry mismatch')
    if args.propose:
        with args.propose.open('xb') as output:
            output.write(encode(result))
    print('proposal', digest(encode(result)))
    print(json.dumps(report['totals'], sort_keys=True))


if __name__ == '__main__':
    main()
