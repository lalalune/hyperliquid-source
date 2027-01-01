"""Extract genuine x86-64 ET_REL inputs first. Run the original storage classifier separately."""
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0, 'research/work-items/RE-009-i3910-storage-reference-check')
from verify import check, summary, refs
from refs import require

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SAVE = 0x38c2e00
MARKER = 'tracker_name..fields..Marker$u20$as$u20$tracker_name..root_dispatch..RootInput$LT$W$GT$$GT$'
ROOTS = {
    'tracker': {0x14ceaa0: MARKER + '6create', 0x14ceac0: MARKER + '5visit'},
    'guards': {0x1696b90: 'RocksDbShard17checkpoint_marker'},
    'archive': {0x232e7d0: '10projection7readers'},
    'expecting': {0x27731f0: 'exp_173_struct_variant_filesnapshotrequest_l4snapshots'},
    'joined': {SAVE: '7Current4save', 0x3c29090: '15account_element', 0x3c29210: '16contract_element',
               0x3c29370: '15storage_element'},
    'display': {0x59ff960: 'CheckpointHome9directory'},
}
CONTROL = {'original': {SAVE: '7Current4save'}}


def digest(data):
    return sha256(data).hexdigest()


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':')).encode()


def portable(item):
    """Remove just the staging prefix on a vendor source file, retaining crate, version, suffix and position."""
    if 'location' in item:
        path, line, col = item['location']
        if '/vendor/' in path:
            item['location'] = ['./vendor/' + path.rsplit('/vendor/', 1)[1], line, col]
    return item


def frame(data):
    if data is None:
        return None
    return {k: (v.hex() if isinstance(v, bytes) else list(v) if isinstance(v, tuple) else v)
            for k, v in data.items() if k in refs.uc.FIELDS}


class Symbols:
    """Use the reference check's symbol lookup without a target image."""
    symbol = refs.placer.Placer.symbol

    def __init__(self, build):
        self.build = build


def inputs(row):
    return {k: row[k] for k in ('start', 'symbol', 'bytes', 'sha256', 'harness')} | {
        'fields': [{k: f[k] for k in ('offset', 'kind', 'delta', 'compiled')} for f in row['fields']]}


def harness(label):
    return 'extra-reference-' + label


def initializer(engine, obj, index):
    _, holder, sec, offset, _, kind = engine.symbol(obj, index)
    require((offset, kind) == (0, refs.placer.SECTION), 'expected BUILD_MODE section')
    (at, (k, idx, add)), = holder.relocations(sec).items()
    require((at, k, add) == (0, 1, 0), 'initializer must have one ABS64 relocation')
    _, owner, code, pos, _, typ = engine.symbol(holder, idx)
    require(typ == refs.placer.SECTION and pos == 0, 'initializer function section')
    (names, _, _, size), = [f for f in owner.functions() if f[1:3] == (code, pos)]
    body, masks = owner.body(code, pos, size)
    return dict(section=refs.plain(holder.section_name(sec)), alignment=holder.sh[sec][8],
                raw=holder.section(sec).hex(), pointer=[at, k, add], callback=refs.plain(sorted(names)[0]),
                code=body.hex(), masks=masks)


def extract(folder, label, wanted, library, cells):
    paths = sorted(p for p in folder.glob('*.o') if 'no-opt' not in p.name)
    require(len({p.name.split('.')[0] for p in paths}) == 1, 'one program per object folder')
    build = refs.placer.Build([p.read_bytes() for p in paths], library)
    engine, out = Symbols(build), {}
    for obj in build.objects:
        for names, sec, pos, size in obj.functions():
            name = refs.plain(sorted(names)[0])
            candidates = [a for a, suffix in wanted.items() if name.endswith(suffix)]
            if not candidates:
                continue
            start, = candidates
            require(hex(start) not in out, 'multiple definitions')
            raw, masks = obj.body(sec, pos, size)
            fields, relocs, callees = [], [], {}
            for at, (kind, idx, add) in sorted(obj.relocations(sec).items()):
                if not pos <= at < pos + size:
                    continue
                offset = at - pos
                require(kind in (2, 4, 9), 'unexpected x86-64 field')
                delta, item = refs.compiled(engine, obj, idx, add, (obj, sec, pos, start))
                fields.append(dict(offset=offset, kind=kind, delta=delta, compiled=portable(item)))
                relocs.append([offset, kind, add])
                if 'cell' in item:
                    cell = initializer(engine, obj, idx)
                    require(item['cell'] == cell['section'], 'initializer section name')
                    require(cells.setdefault(label, cell) == cell, 'more than one cell')
                if start == SAVE and offset in (0x312, 0x335):
                    _, owner, s, off, _, typ = engine.symbol(obj, idx)
                    at_fn = off + (add + 4 if typ == refs.placer.SECTION else 0)
                    code, mask = owner.body(s, at_fn, item['size'])
                    require(tuple((p, 4) for p in item['fields']) == mask, 'save callee masks')
                    require(digest(refs.raw_equal.closure.masked(code, mask)) == item['sha256'], 'callee definition')
                    callees[hex(offset)] = dict(raw=code.hex(), frame=frame(owner.frame(s, at_fn)))
            require(tuple((f['offset'], 4) for f in fields) == masks, 'unexpected relaxations or widths')
            projection = dict(start=hex(start), bytes=size, symbol=name, fields=fields, harness=harness(label),
                              sha256=digest(refs.raw_equal.closure.masked(raw, masks)))
            out[hex(start)] = dict(raw=raw.hex(), frame=frame(obj.frame(sec, pos)), relocations=relocs,
                                   inputs_sha256=digest(canonical(projection)), callees=callees)
    require(set(out) == set(map(hex, wanted)), 'missing compiler input ' + label)
    return out


def collect(objects, profiles, library, directory, prefix, cells):
    compiler = {}
    for label, wanted in profiles.items():
        compiler.update(extract(objects / label, label, wanted, library, cells))
    data = canonical(compiler) + b'\n'
    (directory / (prefix + 'compiler.json')).write_bytes(data)
    print(digest(data), prefix + 'compiler.json')
    return compiler


def classify(objects, profiles, library, target, compiler, directory, prefix):
    rows = []
    for label, wanted in profiles.items():
        hits = refs.windows(objects / label, target, wanted, library)
        for a, suffix in wanted.items():
            row, = (r for r in hits if r['start'] == hex(a) and r['symbol'].endswith(suffix))
            row.pop('body')  # refs.windows fills some words from the capture. Never use this as compiler evidence.
            row['harness'] = harness(label)
            check(target, row)
            for field in row['fields']:
                portable(field['compiled'])
            check(target, row)
            require(digest(canonical(inputs(row))) == compiler[hex(a)]['inputs_sha256'], 'changed compiler input')
            rows.append(row)
    rows.sort(key=lambda r: int(r['start'], 16))
    print(summary(rows))
    text = '[\n' + ',\n'.join(json.dumps(r, separators=(',', ':'), sort_keys=True) for r in rows) + '\n]\n'
    (directory / (prefix + 'records.json')).write_text(text)
    print(digest(text.encode()), prefix + 'records.json')


def main(folder, out):
    out.mkdir()
    library = refs.placer.library()
    sets = [(ROOTS, ''), (CONTROL, 'control-')]
    cells = {}
    projects = [collect(folder, subset, library, out, prefix, cells) for subset, prefix in sets]
    data = canonical(cells) + b'\n'
    (out / 'cells.json').write_bytes(data)
    print(digest(data), 'cells.json')
    target = refs.Target()
    require(digest(target.elf.data) == SHA, 'node #115')
    for (subset, prefix), project in zip(sets, projects, strict=True):
        classify(folder, subset, library, target, project, out, prefix)


if __name__ == '__main__':
    main(*map(Path, sys.argv[1:]))
