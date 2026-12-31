"""RE-005 #3912. MessagePack Action callbacks in the inline-maps Rust build."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
PREV = HERE.with_name('RE-005-i3912-action-enum-calls')
sys.path.insert(0, str(HERE.with_name('RE-005-i3912-action-dispatch-calls')))
import dispatch_calls as calls
from dispatch_calls import data, need, sha


def identity(body, pairs):
    return sha(body+json.dumps(pairs, separators=(',', ':'), sort_keys=True).encode())


def project(functions, symbols):
    """Keep object fields and literal references. Never use target addresses here."""
    keep = set(symbols.values())
    unique = {}
    for name, body, fields in functions:
        name = short(name)
        if name not in keep or not fields or fields[0][1][0] == 'table':
            continue
        if len(body)-4*len(fields) < 128:
            continue
        if any(f['kind'] not in (2, 4, 9) or f['addend'] != -4 for f, _ in fields):
            continue
        pairs = [(f, (k, short(v) if k == 'symbol' else v)) for f, (k, v) in fields]
        key = name, identity(body, pairs)
        need(unique.setdefault(key, (body, pairs)) == (body, pairs), 'inconsistent compiler record')
    return unique


def short(symbol):
    return re.sub(r'17h[0-9a-f]{16}E?(\.llvm\.\d+)?$', '', symbol)


def encode(templates):
    archive, index = bytearray(), []
    for (name, digest), (body, pairs) in sorted(templates.items()):
        index.append([name, digest, len(body), pairs])
        archive.extend(body)
    return {'objects.json': (json.dumps(index, separators=(',', ':'), sort_keys=True)+'\n').encode(),
            'objects.bin': bytes(archive)}


def decode(index, archive):
    cursor, templates = 0, {}
    for name, digest, size, pairs in index:
        body = archive[cursor:cursor+size]
        need(len(body) == size and identity(body, pairs) == digest, 'compiler digest')
        need(size-4*len(pairs) >= 128 and pairs and pairs[0][1][0] != 'table', 'template scope')
        cursor += size
        end = 0
        for f, _ in pairs:
            off = f['offset']
            need(f['kind'] in (2, 4, 9) and f['addend'] == -4 and f['width'] == 4 and
                 off >= end and body[off:off+4] == bytes(4), 'compiler field')
            end = off+4
        need((name, digest) not in templates, 'duplicate template')
        templates[name, digest] = body, pairs
    need(cursor == len(archive), 'archive extent')
    return templates


def rebuild(directory):
    spec = importlib.util.spec_from_file_location('alternate_serializers', data.ALT/'rebuild.py')
    alt = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(alt)
    alt.FIXED.symlink_to(alt.ROOT)
    try:
        functions = alt.build(directory, 'inline-maps', 16)
    finally:
        if alt.FIXED.is_symlink() and alt.FIXED.readlink() == alt.ROOT:
            alt.FIXED.unlink()
    return encode(project(functions, calls.compiler()[2]))


def load_objects():
    return decode(json.loads((HERE/'objects.json').read_bytes()), (HERE/'objects.bin').read_bytes())


def predict(image, compiler, extra, fill):
    inputs, sites, symbols, previous = compiler
    red = calls.redact(image, inputs, fill)
    # Only the literal-supported witnesses establish the six string writers.
    base = calls.children(red, previous, inputs)
    families = calls.families(red, sites, base)
    added = calls.children(red, extra, inputs)
    combined = {k: v.copy() for k, v in base.items()}
    for key, copies in added.items():
        combined.setdefault(key, {}).update(copies)
    choices = calls.classify(red, families, combined)
    out = {}
    for start, family in families.items():
        if family['role'] != calls.WRITE:
            continue
        arms = {}
        for i, field in sites[start].items():
            name = symbols[i]
            options = []
            for addr, (role, off, callee, peer, digest) in sorted(choices[start, name].items()):
                additional = sorted(added.get((name, addr), {}))
                options.append(dict(address=addr, basis=role, offset=off, callee=callee, peer=peer,
                                    object_id=digest, new_templates=additional))
            arms[field] = dict(index=i, offset=field, candidates=options)
        out[start] = family, arms
    return len(added), out


def analyze(image):
    compiler, extra = calls.compiler(), load_objects()
    matches, result = predict(image, compiler, extra, 0)
    need((matches, result) == predict(image, compiler, extra, 255), 'redaction drift')
    # Use the existing register only to select fields still unlinked.
    prior = json.loads((PREV/'comparison.json').read_bytes())
    old = bytes.fromhex((PREV/'placed.hex').read_text())
    need(prior['target_sha256'] == data.SHA, 'prior target')
    rows, archive = [], bytearray()
    lines = ['dispatcher\tindex\tfield\tstatus\tdestinations']
    for r in prior['records']:
        start, end, pos = r['start'], r['end'], r['source_offset']
        if start not in result:
            need(not r['relocations'] and r['after']['raw_equal'], 'earlier JSON')
            continue
        source = old[pos:pos+end-start]
        need(sha(source) == r['source_body_sha256'], 'prior digest')
        family, predictions = result[start]
        off = image.offset(start)
        target = image.blob[off:off+len(source)]
        fields = r['relocations']
        need(all(f in compiler[0][start][1] for f in fields), 'unknown field')
        arms = [predictions[f['offset']] for f in fields]
        for arm in arms:
            options = arm['candidates']
            if len(options) == 1:
                proof = options[0]
                name = compiler[2][arm['index']]
                need(proof['object_id'] in proof['new_templates'], 'missing new object')
                need((name, proof['object_id']) in extra, 'wrong symbol')
                # Two independent specializations may share an address.
                # Check any alias against an earlier unmasked prediction.
                aliases = []
                for other in predictions.values():
                    if other['index'] == arm['index']:
                        continue
                    if any(p['address'] == proof['address'] for p in other['candidates']):
                        at = other['offset']
                        need(len(other['candidates']) == 1 and at not in {f['offset'] for f in fields},
                             'ambiguous shared destination')
                        need(source[at:at+4] == struct.pack('<i', proof['address']-(start+at+4)),
                             'prior alias disagreement')
                        aliases.append(other['index'])
                proof['other_arms'] = aliases
                status = 'new'
            else:
                status = 'ambiguous' if options else 'unresolved'
            addrs = ','.join(hex(p['address']) for p in options) or '-'
            lines.append(f"{start:#x}\t{arm['index']}\t{arm['offset']}\t{status}\t{addrs}")
        body, keep, placed = calls.link(start, source, fields, arms)
        before = data.compare(source, target, fields)
        after = data.compare(body, target, keep)
        need(before == r['after'] and sha(target) == r['target_body_sha256'], 'previous comparison')
        need(after['relocation_qualified'] and after['raw_equal_bytes'] > before['raw_equal_bytes'],
             f'prediction mismatch at {start:#x}')
        for field, address in placed.items():
            shifted = struct.pack('<i', address+8-(start+field+4))
            need(shifted != target[field:field+4], 'shift accepted')
        rows.append(dict(start=start, end=end, source_offset=len(archive), source_body_sha256=sha(body),
                         prior_sha256=sha(source), target_body_sha256=sha(target), family=family,
                         arms=arms, placed=len(placed), before=before, after=after, relocations=keep))
        archive.extend(body)
    report = dict(target_sha256=data.SHA, fills=[0, 255], templates=len(extra),
                  symbol_fde_matches=matches, records=rows)
    return report, bytes(archive), '\n'.join(lines)+'\n'


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('--build', type=Path)
    cli.add_argument('--write', action='store_true')
    args = cli.parse_args()
    if args.build:
        for name, raw in rebuild(args.build).items():
            need(raw == (HERE/name).read_bytes(), 'clean build drift')
            print(name, len(raw), sha(raw))
    report, code, log = analyze(data.model.load_image(data.NODE, data.SHA))
    for name, text in data.render(report, code, log).items():
        if args.write:
            (HERE/name).write_text(text)
        need(text == (HERE/name).read_text(), 'drift in '+name)
    print('node115', data.SHA, 'templates', report['templates'], 'matches', report['symbol_fde_matches'])
    rows = report['records']
    for r in rows:
        print(hex(r['start']), r['placed'], 'new,', len(r['relocations']), 'left,',
              r['before']['raw_equal_bytes'], '->', r['after']['raw_equal_bytes'], 'raw')
    print(len(rows), 'FDEs,', len(code), 'bytes, fills 00 and FF agree,',
          sum(r['placed'] for r in rows), 'new,', sum(len(r['relocations']) for r in rows), 'remaining')
    print(sum(r['before']['raw_equal_bytes'] for r in rows), '->',
          sum(r['after']['raw_equal_bytes'] for r in rows), 'raw equal')
