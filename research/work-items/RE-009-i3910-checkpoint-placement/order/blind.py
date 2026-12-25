"""RE-009 #3910. Determine only what survives every permitted role permutation."""
import argparse
from collections import Counter
import itertools
import json
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from assignment import exclusion_audit
from compare import (HI, LO, SHA, TABLES, TARGET, Outside, bindings, body, check,
                     layouts, predict_group, predict_unwind, sha, unresolved)


def order_by_address(mapping):
    return sorted(mapping, key=mapping.get)


def masks(options):
    variable = bytearray(len(options[0]))
    for value in options:
        for i, (a, b) in enumerate(zip(value, options[0], strict=True)):
            variable[i] |= a ^ b
    keep = bytes(b ^ 255 for b in variable)
    fixed = bytes(v & m for v, m in zip(options[0], keep, strict=True))
    check(all(bytes(v & m for v, m in zip(x, keep, strict=True)) == fixed for x in options),
          'mask must be valid for every hypothesis')
    return fixed, keep


def blind(elf, src, captured):
    # Outside discards the seven functions, their padding and seven FDEs.
    # It does not expose the LSDA section. Never open the original code
    # view or load the parent packet's assignments, placed output or calls.
    img = Outside(elf)
    check(LO == img.group[0] and len(img.group) == 7, 'wrong group')
    check(img.hidden == [(LO, HI), (img.starts[LO], img.starts[HI])], 'missing mask')
    check('.gcc_except_table' not in img.sections, 'visible LSDA')
    for section, (start, end) in zip(('.text', '.eh_frame'), img.hidden):
        at = start - img.base[section]
        check(img.sections[section][at:at+end-start] == b'\xcc' * (end-start), 'missing erasure')
        try:
            img.at(start, 1, section)
        except ValueError:
            pass
        else:
            raise ValueError('accessor allowed a hidden read')
    starts, drivers, names, personality, evidence = bindings(img, captured, False)
    folds = img.group[4:]
    audit = exclusion_audit(elf, img, src, folds)
    # A sole-callee check over all seven windows leaves three destinations.
    external = img.incoming(list(drivers.values()) + folds)
    check(not any(external.values()), 'additional direct witness')
    check(not set(drivers.values()).intersection(img.dyn.values()), 'address-taken driver')
    audit['outside_direct_calls_or_jumps'] = {hex(k): v for k,v in external.items()}
    audit['erased'] = [[hex(a),hex(b)] for a,b in img.hidden]
    audit['genuinely_disjoint_roles'] = {
        'scanners': order_by_address({k: starts[k] for k in TABLES}),
        'decoders': order_by_address({k: names[src[k+'_decode']['symbol']] for k in TABLES}),
        **{tag: order_by_address({k:int(evidence['rayon'][k]['chain'][i],16) for k in TABLES})
           for i, tag in enumerate(('dispatchers', 'bridges', 'consumers', 'encoders'))}}
    audit['dispatchers'] = {k: hex(v) for k,v in drivers.items()}
    check(len({body(src[k+'_fold']) for k in TABLES}) == 1, 'distinct fold templates')
    check(len({(src[k+'_fold']['fde'][16:],src[k+'_fold']['lsda']) for k in TABLES}) == 1,
          'different fold unwind classes')
    predicted = predict_unwind(img, src, personality)
    audit['single_unwind_layout'] = {k: sha(d) for k, (va,d) in predicted.items()}
    common = predict_group(img, src, starts, names)
    variants = layouts(img, src, starts, names)
    check(len(variants) == 6, 'candidate count')
    discriminators, fixed_bits, mask_bits, witnesses = [], bytearray(), bytearray(), []
    record = {}
    for va in img.group:
        raws = [v[va][0] for v in variants.values()]
        fixed, keep = masks(raws)
        base, fields = common[va]
        contingent = set(unresolved(fields))
        check(len(fixed) == len(base), 'window length')
        allowed = {i for off in contingent for i in range(off, off+4)}
        check(all(k in allowed or (keep[k]==255 and fixed[k]==base[k]) for k in range(len(base))),
              'uncertainty escaped a withheld field')
        record[hex(va)] = dict(size=len(base), fully_fixed_bytes=keep.count(255),
                               fixed_bits=sum(b.bit_count() for b in keep))
        for off in sorted(contingent):
            options = [v[off:off+4] for v in raws]
            check(len(set(options)) == 3, 'dispatch alternatives')
            check(keep[off+2:off+4] == b'\xff\xff', 'signed high half differs')
            witnesses.append(dict(field=hex(va+off), candidates=[b.hex() for b in options],
                                  mask=keep[off:off+4].hex(), fixed=fixed[off:off+4].hex()))
            discriminators.append(options)
        fixed_bits.extend(fixed)
        mask_bits.extend(keep)
    # Counts only. No witness values are observed. The six candidate
    # variants are generated before these tests and never ranked.
    subset_counts = {}
    for n in (0,1,2):
        hist = Counter()
        for group in itertools.combinations(discriminators,n):
            hist[len({tuple(g[i] for g in group) for i in range(6)})] += 1
        subset_counts[str(n)] = {str(k):v for k,v in sorted(hist.items())}
    check(subset_counts['1'] == {'3': 9}, 'one-field prediction changed')
    check(len(fixed_bits) == 8452 and mask_bits.count(255) == 8434, 'byte denominator')
    check(all(bytes(v & k for v,k in zip(b''.join(image[a][0] for a in img.group), mask_bits,
                                         strict=True)) == fixed_bits
              for image in variants.values()), 'failed projected comparisons')
    labels = [dict(zip(TABLES, map(hex, key), strict=True)) for key in variants]
    return dict(node115=SHA, evidence=audit, role_candidates=labels, fields=witnesses,
                records=record, distinguishable_classes_by_field_subsets=subset_counts,
                predicted_bytes=mask_bits.count(255), bytes=len(mask_bits),
                predicted_bits=sum(b.bit_count() for b in mask_bits),
                total_bits=8*len(mask_bits), fixed_projection_sha256=sha(fixed_bits),
                certainty_mask_sha256=sha(mask_bits))


def main(write):
    check(sha(TARGET.read_bytes()) == SHA, 'wrong node')
    captured = json.loads((HERE.parent / 'object.json').read_text())
    with TARGET.open('rb') as f:
        report = blind(ELFFile(f), captured['functions'], captured)
    output = json.dumps(report, sort_keys=True, indent=2) + '\n'
    name = HERE / 'blind.json'
    if write:
        name.write_text(output)
    else:
        check(name.read_text() == output, 'stale blind record')
    print('node115', SHA)
    print('Erased code and FDEs', report['evidence']['erased'], 'LSDA unavailable')
    print('Order by external role', report['evidence']['genuinely_disjoint_roles'])
    print('Hypotheses', len(report['role_candidates']), 'different displacements', len(report['fields']))
    print('Fixed bytes', report['predicted_bytes'], '/', report['bytes'],
          'bits', report['predicted_bits'], '/', report['total_bits'])
    print('Subset size -> distinct class count -> number of subsets',
          report['distinguishable_classes_by_field_subsets'])
    print('No hidden body or witness operand opened for verification.')
    print(name.name, sha(output.encode()))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    main(parser.parse_args().write)
