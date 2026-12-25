"""Preserve the reference report and check a newly linked Rust witness.

Cargo's path-dependent crate disambiguators and linked VAs can differ even
with an identical Cargo.lock. No instruction or relocation is removed from
the underlying verification. This module runs after that verification.
"""
# SPDX-License-Identifier: MIT
from copy import deepcopy
import hashlib
import json
import re

PAIR = re.compile(r'([0-9a-f]+):([0-9a-f]+)$')
CRATE = re.compile(r'Cs[0-9a-zA-Z]+_')
ADDRESS = {'compiler_address', 'compiler_method', 'compiler_vtable',
           'compiler_descriptor', 'source'}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def identity(doc):
    """Keep source address aliasing within each build and every node address.

    This works on JSON-decoded reports so that integer object keys (slot
    offsets) have the same representation on both sides.
    """
    aliases = {'main': {}, 'map': {}}

    def alias(profile, va):
        ids = aliases[profile]
        return ids.setdefault(va, len(ids))

    def pair(key, profile):
        m = PAIR.fullmatch(key)
        if not m:
            return key
        return f"{m[1]}:{alias(profile, int(m[2], 16))}"

    def walk(value, profile='main', field=''):
        if isinstance(value, list):
            return [walk(item, profile, field) for item in value]
        if isinstance(value, str):
            if field in ADDRESS or field == 'source_slots':
                return alias(profile, int(value, 16))
            if field in ('symbols', 'symbol'):
                return CRATE.sub('Cs_', value)
            return pair(value, profile)
        if not isinstance(value, dict):
            return value
        if field == 'lower_import_limit':
            profile = 'map'
        if 'compiler_method' in value:
            profile = value['profile']
        result = {}
        for k, v in value.items():
            if k == 'source_sha256' and 'operands' in value:
                # Checked separately against complete unmasked code digests.
                continue
            if k in ('raw_equal_bytes', 'raw_difference_offsets') and field in (
                    'comparison', 'slot_bodies'):
                continue
            name = pair(k, profile)
            result[name] = walk(v, profile, 'source_slots' if field == 'source_slots' else k)
        return result

    return walk(doc)


def code_digests(doc, images):
    """Bind even the failed trials to every source byte outside true PC fields."""
    seen = []

    def visit(obj, profile='main'):
        if isinstance(obj, list):
            for item in obj:
                visit(item, profile)
        if not isinstance(obj, dict):
            return
        if 'operands' in obj:
            image = images[profile]
            va = int(obj['compiler_address'], 16)
            code = image.code(va)
            require(digest(code) == obj['source_sha256'], 'source digest mismatch')
            actual = image.relocations(va)
            records = [{k: r[k] for k in ('offset', 'kind', 'addend')}
                       for r in obj['operands']]
            require(actual == records, 'different emitted relocation descriptors')
            included = bytearray()
            pos = 0
            for r in actual:
                if r['kind'] == 22:
                    # Both linker-relaxed TLS immediates stay visible.
                    require(obj['symbols'] == ['_rjem_sdallocx'], 'unexpected TLS')
                    continue
                i = r['offset']
                require(r['kind'] in (2, 4, 9, 42) and pos <= i <= len(code)-4,
                        'unsupported PC field in source witness')
                included += code[pos:i]
                pos = i+4
            included += code[pos:]
            seen.append([profile, obj['address'], len(included), digest(included)])
        for name, item in obj.items():
            visit(item, 'map' if name == 'lower_import_limit' else profile)

    visit(doc)
    return seen


def controls(doc):
    """Reject changed addends, slot routing, type names and negative outcomes."""
    baseline = identity(doc)
    for field in ('relocation', 'type', 'alias', 'negative'):
        changed = deepcopy(doc)
        if field == 'relocation':
            item = next(iter(changed['slot_methods'].values()))
            item['operands'][0]['addend'] += 1
        elif field == 'type':
            item = changed['vtables'][0]
            item['symbol'] = item['symbol'].replace('TwapState', 'OrderCore')
        elif field == 'alias':
            item = changed['vtables'][0]
            item['source_slots']['24'] = changed['vtables'][1]['source_slots']['24']
        else:
            item = next(v for v in changed['child_bodies'].values()
                        if 'indexmap_source_link' in v)
            item['source_size'] = item['node_size']
        require(identity(changed) != baseline, 'accepted changed ' + field)


def check_report(here, report, src, alt, write):
    reference = here / 'records.json'
    index = here / 'replay-identity.json'
    images = {'main': src, 'map': alt}
    hashes = {key: digest(img.data) for key, img in images.items()}
    current = json.loads(report)
    signatures = code_digests(current, images)
    controls(current)
    if write:
        reference.write_bytes(report)
        pin = dict(reference_elf_sha256=hashes, records_sha256=digest(report),
                   source_code=signatures)
        index.write_text(json.dumps(pin, indent=1) + '\n')
    expected = json.loads(index.read_bytes())
    original = reference.read_bytes()
    require(digest(original) == expected['records_sha256'], 'reference report changed')
    require(signatures == expected['source_code'], 'unmasked source code changed')
    if hashes == expected['reference_elf_sha256']:
        require(original == report, 'identical ELF inputs require identical raw records')
        mode = 'byte-identical reference report'
    else:
        require(identity(json.loads(original)) == identity(current),
                'alternate linked report differs beyond placement or crate hashes')
        mode = 'alternate linked placement'
    print('ELF digests', json.dumps(hashes, sort_keys=True))
    print('checked', len(signatures), 'code witnesses and four portability controls')
    print('reference report', digest(original))
    print('current report', digest(report), mode)
