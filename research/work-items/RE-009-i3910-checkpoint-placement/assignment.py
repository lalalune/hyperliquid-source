"""RE-009 #3910. Separate two observed dispatcher fields from seven predictions."""
import argparse
import itertools
import json
import re

from elftools.elf.elffile import ELFFile

from compare import (HERE, SHA, TABLES, TARGET, Outside, bindings, check,
                     i32, layouts, one, predict_group, sha, signed,
                     target_at, unresolved)


def exclusion_audit(elf, img, src, folds):
    # Include even undecodable candidate call/jump bytes and unaligned
    # LEA RIP-relative references outside the seven functions.
    text, base = img.sections['.text'], img.base['.text']
    direct, lea = [], []
    for pattern, width, found in [(rb'[\xe8\xe9]', 1, direct),
                                  (rb'\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', 2, lea)]:
        for m in re.finditer(pattern, text):
            pos = m.start() + width
            if pos + 4 <= len(text) and target_at(text, base, pos) in folds:
                found.append(hex(base + m.start()))
    dyn = [hex(a) for a, v in img.dyn.items() if v in folds]
    names = [s.name for s in elf.get_section_by_name('.dynsym').iter_symbols()
             if s['st_value'] in folds]
    check(not direct and not lea and not dyn and not names and
          elf.get_section_by_name('.symtab') is None, 'check new external references')
    order = sorted(TABLES, key=lambda role: src[role + '_fold']['section'])
    return dict(external_e8_e9=direct, external_lea=lea, relative_relocations=dyn,
                dynamic_symbols=names, local_object_order=order)


def assignments(folds, drivers, offset, observations):
    # Every observation names a role through a disjoint, unique, typed
    # dispatcher. No scanner or other fold bytes participate in this step.
    labels = {addr: key for key, addr in drivers.items()}
    check(len(labels) == 3, 'dispatcher labels must be injective')
    constraints = {}
    for va, raw in observations.items():
        check(va in folds and len(raw) == 4, 'invalid observation')
        destination = va + offset + 4 + i32(raw)
        check(destination in labels, 'unrecognized dispatcher')
        constraints[va] = labels[destination]
    return [order for order in itertools.permutations(folds)
            if all(order[TABLES.index(label)] == va for va, label in constraints.items())]


def read_fields(elf, addresses, off):
    text = elf.get_section_by_name('.text')
    result = {}
    for va in addresses:
        elf.stream.seek(text['sh_offset'] + va + off - text['sh_addr'])
        raw = elf.stream.read(4)
        check(len(raw) == 4, 'missing witness')
        result[va] = raw
    return result


def predict(elf, img, captured, registry):
    src = captured['functions']
    starts, drivers, names, _, _ = bindings(img, captured, registry)
    common = predict_group(img, src, starts, names)
    variants = layouts(img, src, starts, names)
    folds = tuple(img.group[4:])
    audit = exclusion_audit(elf, img, src, folds)
    offset = one(set(one(unresolved(common[va][1])) for va in folds))
    check(all(common[va][0][offset - 1:offset + 4] == b'\xe8' + bytes(4)
              for va in folds), 'compiler PLT32 placeholders')
    # Commit to the first two folds by VA, before any reads. Keep their
    # entire dispatcher fields unchanged in the compiler output.
    anchors = read_fields(elf, folds[:2], offset)
    order = one(assignments(folds, drivers, offset, anchors))
    by_va = {va: key for key, va in starts.items()}
    by_va.update({va: k + '_fold' for k, va in zip(TABLES, order)})
    chosen = variants[order]
    buf, rows = bytearray(), []
    for va in img.group:
        code, fields = chosen[va]
        mask = []
        if va in anchors:
            code = common[va][0]
            f = one(f for f in fields if f['cross_check'])
            check(f['offset'] == offset and f['type'] == 4, 'anchor field')
            mask.append({k: f[k] for k in ('offset', 'width', 'type', 'addend', 'symbol')})
        rows.append(dict(start=va, end=va+len(code), role=by_va[va], source_offset=len(buf),
                         source_body_sha256=sha(code), relocations=mask,
                         predicted_fields=len(fields)-len(mask)))
        buf.extend(code)
    check(sum(r['predicted_fields'] for r in rows) == 159, 'placed fields')
    return bytes(buf), rows, drivers, offset, anchors, order, variants, audit


def controls(elf, img, drivers, offset, order, variants):
    folds = tuple(img.group[4:])
    observed = read_fields(elf, folds, offset)
    counts, swapped, shifted = [], 0, 0
    for n in range(4):
        for group in itertools.combinations(folds, n):
            pairs = {a: observed[a] for a in group}
            orders = assignments(folds, drivers, offset, pairs)
            check(len(orders) == (6, 2, 1, 1)[n] and order in orders, 'assignment count')
            counts.append(dict(sites=[hex(a+offset) for a in group], orders=len(orders)))
            if n != 2:
                continue
            a, b = group
            # A valid but swapped pair changes predictions in disjoint scanners.
            swapped_calls = {a: signed(i32(observed[b])+b-a), b: signed(i32(observed[a])+a-b)}
            other = one(assignments(folds, drivers, offset, swapped_calls))
            check(sum(variants[other][v][0] != variants[order][v][0]
                      for v in img.group[:4]) == 2, 'swapped role')
            swapped += 1
            check(not assignments(folds, drivers, offset, {a: swapped_calls[a], b: pairs[b]}),
                  'reused dispatcher')
            for v in group:
                for delta in (-1, 1):
                    try:
                        assignments(folds, drivers, offset, {**pairs, v:signed(i32(pairs[v])+delta)})
                    except ValueError:
                        shifted += 1
                    else:
                        raise AssertionError('shifted witness retained')
    check((swapped, shifted) == (3, 12), 'controls')
    return dict(subsets=counts, swaps=swapped, duplicate_dispatchers=3, shifted=shifted)


def main(args):
    check(sha(TARGET.read_bytes()) == SHA, 'node identity')
    captured = json.loads((HERE / 'object.json').read_text())
    with TARGET.open('rb') as file:
        elf = ELFFile(file)
        img = Outside(elf)
        buf, rows, drivers, off, anchors, order, variants, audit = predict(
            elf, img, captured, args.registry)
        # All output bytes are frozen before validation opens the held-out code.
        checks = controls(elf, img, drivers, off, order, variants)
        text = elf.get_section_by_name('.text')
        original = text.data()
        for r in rows:
            a, k = r['start'], r['source_offset']
            pos, size = a - text['sh_addr'], r['end'] - a
            target, code = original[pos:pos+size], buf[k:k+size]
            check(target == variants[order][a][0], 'disjoint verification')
            if a in anchors:
                check(code[off:off+4] == bytes(4) and target[off:off+4] == anchors[a],
                      'masked witnesses')
                check(code[:off] == target[:off] and code[off+4:] == target[off+4:],
                      'other anchor body fields')
            else:
                check(code == target, 'held-out body')
            r.update(target_body_sha256=sha(target), raw_equal=sum(x==y for x,y in zip(code,target)))
    results = dict(target_sha256=SHA, records=rows, controls=checks, audit=audit,
                   dispatchers={k:hex(v) for k,v in drivers.items()},
                   observed_fields={hex(va+off):raw.hex() for va,raw in anchors.items()},
                   roles={k:hex(v) for k,v in zip(TABLES,order)},
                   source_sha256=sha(buf), source_bytes=len(buf), predicted_fields=159,
                   raw_equal=sum(r['raw_equal'] for r in rows))
    print('node115', SHA)
    print('External direct, LEA, dynamic and symbol references absent. Object order',
          audit['local_object_order'])
    print('Only observed fields', results['observed_fields'], 'roles', results['roles'])
    for r in rows:
        print(hex(r['start']), r['role'], r['raw_equal'], '/', r['end']-r['start'],
              'masked fields', len(r['relocations']))
    print('Two disjoint witnesses. 159/161 fields,', results['raw_equal'], '/', len(buf),
          'bytes, exact outside 8 witness bytes')
    print('Compatible assignments by subset', [r['orders'] for r in checks['subsets']])
    print('Rejected 3 swaps, 3 duplicate dispatchers and 12 shifted references')
    for name, data in [('anchored.bin', buf), ('anchored.json',
                         (json.dumps(results, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        else:
            check((HERE / name).read_bytes() == data, 'stale ' + name)
        print(name, len(data), sha(data))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--registry', action='store_true')
    parser.add_argument('--write', action='store_true')
    main(parser.parse_args())
