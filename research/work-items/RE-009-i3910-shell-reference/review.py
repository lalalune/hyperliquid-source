"""Record the link inputs first, then run the original reference classifier on this same build."""
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0, 'research/work-items/RE-009-i3910-storage-reference-check')
from verify import check, summary, refs
from refs import require

ROOTS = {0x15024a0: '2fu19write_bytes_to_file', 0x15028f0: '2fu21copy_dir_with_options',
         0x1505a50: '2fu5touch', 0x1535fd0: '5Shell10wait_inner'}
PROFILE = 'shell-reference'
DIAGNOSTICS = ('11ensure_dirs0', '10wait_inner0', '10wait_inners_0')


def digest(data):
    return sha256(data).hexdigest()


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':')).encode()


def inputs(row):
    return {k: row[k] for k in ('start', 'bytes', 'symbol', 'sha256', 'harness')} | {
        'fields': [{k: f[k] for k in ('offset', 'kind', 'delta', 'compiled')} for f in row['fields']]}


class Symbols:
    """The same compiler symbol resolution as refs.windows. No target input."""
    symbol = refs.placer.Placer.symbol

    def __init__(self, build):
        self.build = build


def frame(data):
    return {k: (v.hex() if isinstance(v, bytes) else list(v) if isinstance(v, tuple) else v)
            for k, v in data.items() if k in refs.uc.FIELDS} if data else None


def helper(engine, obj, idx, add, ref):
    """The actual function definition selected by refs.compiled, including the local-exec TLS fields."""
    _, owner, sec, off, _, typ = engine.symbol(obj, idx)
    pos = off + (add + 4 if typ == refs.placer.SECTION else 0)
    raw, masks = owner.body(sec, pos, ref['size'])
    require(ref['fields'] == [a for a, width in masks if width == 4]
            and digest(refs.raw_equal.closure.masked(raw, masks)) == ref['sha256'], 'helper binding')
    tls = []
    for place, (kind, sym, plus) in sorted(owner.relocations(sec).items()):
        if pos <= place < pos + len(raw) and kind == 23:
            label = owner.symbol(sym)
            definition, = [(file.section_name(s), size, typ)
                           for file in engine.build.objects for name, typ, s, _, size in file.syms
                           if typ == 6 and 0 < s < len(file.sh) and file.text(name) == label]
            section, size, typ = definition
            tls.append([place - pos, kind, plus, refs.plain(label), section.split('.')[1], size, typ])
    return dict(body=raw.hex(), frame=frame(owner.frame(sec, pos)), tls=tls)


def project(folder, library, helpers):
    files = sorted(f for f in folder.glob('*.o') if 'no-opt' not in f.name)
    require(len({p.name.split('.')[0] for p in files}) == 1, 'one program')
    build = refs.placer.Build([p.read_bytes() for p in files], library)
    engine, result = Symbols(build), {}
    disputed = {(r['start'], f['offset']) for r in json.loads((refs.HERE.parent / 'RE-009-i3910-storage-integration/baseline' / 'records.json').read_bytes())
                if r['start'] in set(map(hex, ROOTS)) for f in r['fields'] if f['class'] == 'other'}
    for obj in build.objects:
        for names, sec, pos, size in obj.functions():
            name = refs.plain(sorted(names)[0])
            roots = [k for k, part in ROOTS.items() if name.endswith(part)]
            if not roots:
                continue
            start, = roots
            require(hex(start) not in result, 'repeated root')
            raw, masks = obj.body(sec, pos, size)
            fields, literals = [], {}
            for at, (kind, idx, add) in sorted(obj.relocations(sec).items()):
                if not pos <= at < pos + size:
                    continue
                require(kind in (2, 4, 9), 'unexpected root relocation')
                delta, ref = refs.compiled(engine, obj, idx, add, (obj, sec, pos, start))
                fields.append(dict(offset=at - pos, kind=kind, delta=delta, compiled=ref))
                if (hex(start), at - pos) in disputed:
                    h = helper(engine, obj, idx, add, ref)
                    require(helpers.setdefault(ref['function'], h) == h, 'inconsistent helper object')
                if any(k in ref.get('function', '') for k in DIAGNOSTICS):
                    _, owner, s, off, _, typ = engine.symbol(obj, idx)
                    a = off + (add + 4 if typ == refs.placer.SECTION else 0)
                    method, sym, plus = owner.relocations(s)[a + 0x34]
                    shift, item = refs.compiled(engine, owner, sym, plus, (owner, s, a, 0))
                    require((method, shift, item['pointers']) == (2, 0, []), 'diagnostic literal')
                    literals[ref['function']] = item['data']
            require(tuple((f['offset'], 4) for f in fields) == masks, 'compiler fields')
            target_free = dict(start=hex(start), bytes=size, symbol=name, fields=fields,
                               sha256=digest(refs.raw_equal.closure.masked(raw, masks)), harness=PROFILE)
            result[hex(start)] = dict(body=raw.hex(), frame=frame(obj.frame(sec, pos)),
                                      inputs_sha256=digest(canonical(target_free)), diagnostics=literals)
    require(set(result) == set(map(hex, ROOTS)), 'missing roots')
    return result


def main(folder, out):
    out.mkdir()
    library = refs.placer.library()
    helpers = {}
    compiler = project(folder, library, helpers)
    (out / 'helpers.json').write_bytes(canonical(helpers) + b'\n')
    (out / 'compiler.json').write_bytes(canonical(compiler) + b'\n')
    target = refs.Target()
    rows = refs.windows(folder, target, ROOTS, library)
    for row in rows:
        row.pop('body')  # refs.windows may fill operands from the capture. Do not use them for placement.
        row['harness'] = PROFILE
        check(target, row)
    rows = refs.best(rows)
    require(list(map(hex, ROOTS)) == [r['start'] for r in rows], 'four roots in one program')
    for row in rows:
        entry = compiler[row['start']]
        require(digest(canonical(inputs(row))) == entry['inputs_sha256'], 'compiler projection changed')
        print(row['start'], row['bytes'], [(hex(f['offset']), f['class'], f['compiled'].get('size'))
                                          for f in row['fields'] if f['class'] not in refs.SAME])
    print(summary(rows))
    text = '[\n' + ',\n'.join(json.dumps(r, separators=(',', ':'), sort_keys=True) for r in rows) + '\n]\n'
    (out / 'records.json').write_text(text)
    for name in ('compiler.json', 'helpers.json', 'records.json'):
        print(digest((out / name).read_bytes()), name)


if __name__ == '__main__':
    main(*map(Path, sys.argv[1:]))
