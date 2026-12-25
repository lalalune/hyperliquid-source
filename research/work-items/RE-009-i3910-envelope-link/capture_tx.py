"""Recover one executable's active scan, block, envelope, switch and variant edges."""
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
B = HERE.with_name('RE-009-i3910-body-link')
D = HERE.with_name('RE-009-i3910-drop35')
sys.path.insert(0, str(B))
from capture_lld import (STARTS, NODE, c, capture, code_members, details, linked, members_for_map,
                         require, selected, sha, write)
from logs_lld import save_gzip, map_excerpt

TX = 0x23001a0
ARMS = (0x22fb2f0, 0x22fb3f0, 0x230fe00, 0x230fec0)
LABELS = ('tx', '1559', '2930', '4844', '7702')
ALL = (*STARTS, TX, *ARMS)
EDGES = ((3, (0x31, 0x161)), (4, (0x49,)), (4, (0x6f,)), (4, (0x52,)), (4, (0x78,)))
EXPERIMENTS = ('plain2', 'plain3', 'direct3', 'vec2', 'vec3')


def active(records, image, full):
    roots = selected(records, image, STARTS)
    if not full:
        return roots
    for start, (source, sites) in zip(ALL[4:], EDGES, strict=True):
        site, owner = roots[source]
        refs = [f for f in owner['fields'] if f['offset'] in sites]
        require(tuple(f['offset'] for f in refs) == sites, 'edge omitted')
        require(all((f['to'], f['kind'], f['delta']) == (hex(start), 4, 0) for f in refs), 'edge class')
        (where, imported), = {image.destination(site, off, 4, 0) for off in sites}
        symbol, = {f['compiled']['function'] for f in refs}
        n, = {f['compiled']['size'] for f in refs}
        require(imported is None and image.elf.fdes[where]['end'] == where+n, 'callee extent')
        hits = [r for r in records if r['start'] == hex(start) and r['symbol'] == symbol]
        require(hits and all(r == hits[0] for r in hits), 'ambiguous callee')
        roots.append((where, hits[0]))
    return roots


def leaf_frame(raw):
    require(all(raw[k] is None for k in ('personality', 'lsda', 'sites', 'types', 'filters')),
            'unexpected leaf exception data')
    return dict(size=raw['range'], cie=raw['cie'].hex(), cfa=raw['cfa'].hex(),
                personality=None, lsda=None, sites=None, types=None, filters=None)


def special(image, target, row, site, lookup, folder, image_sha):
    """Preserve no-LSDA frames and resolve both ET_REL and linked relative jump tables."""
    n = row['bytes']
    name, sec, file, total = lookup(site, n)
    blob = file.read_bytes()
    obj = c.refs.uc.Object(blob)
    names, idx, off, size = next(r for r in obj.functions() if obj.section_name(r[1]) == sec)
    require(size == n and off == 0 and row['symbol'] in map(c.refs.plain, names), 'whole object section')
    raw, fields = obj.body(idx, off, size)
    require(sha(raw) == row['sha256'] and list(fields) == [(f['offset'],4) for f in row['fields']],
            'object bytes or masks')
    code = image.read(site, n)
    require(c.scan.mask(code, [o for o, _ in fields]) == raw, 'relaxed field')
    as_leaf = int(row['start'], 16) in ARMS[2:]
    if as_leaf:
        relas = []
        for at, (kind, j, addend) in sorted(obj.relocations(idx).items()):
            label, _, section, _, _ = obj.syms[j]
            relas.append([at, kind, addend, obj.text(label) if label else obj.section_name(section)])
        member = dict(member=file.name+'.o', sha256=sha(blob), names=names, section=sec,
                      relas=relas, frame=leaf_frame(obj.frame(idx, off)), bytes=raw.hex())
        frame = unwind = leaf_frame(image.elf.frame(site))
        facts = details(image, site, row, target)
    else:
        with TemporaryDirectory(dir=folder) as tmp:
            os.link(file, Path(tmp)/(file.name+'.o'))
            member = capture.object_record(Path(tmp), row)
        require(member['section'] == sec and member['bytes'] == raw.hex(), 'switch member')
        unwind = c.unwind(image.elf.frame(site))
        frame = c.base.frame(image, site)
        dispatch, *other = row['fields']
        k = dispatch['offset']
        require((k, dispatch['kind'], dispatch['delta']) == (16, 2, 0), 'switch load')
        _, j, _ = obj.relocations(idx)[k]
        table = obj.syms[j][2]
        source = obj.section_name(table)
        require(source == member['relas'][0][3] and source.startswith('.rodata.'), 'table name')
        relas = []
        for at, (kind, j, addend) in sorted(obj.relocations(table).items()):
            require(obj.syms[j][2] == idx, 'table points across sections')
            relas.append([at, kind, addend, sec])
        member['table'] = dict(section=source, data=obj.section(table).hex(), relas=relas)
        table_va, imported = image.destination(site, k, 2, 0)
        require(imported is None and image.section(table_va) == '.rodata', 'table region')
        values = image.read(table_va, 16)
        arms = [table_va+v-site for v in struct.unpack('<4i', values)]
        require(arms == dispatch['compiled']['arms'], 'live table')
        entry = dict(offset=k, operand_target=hex(table_va), to=hex(table_va), data=values.hex())
        facts = [entry, *details(image, site, dict(row, fields=other), target)]
    return dict(start=hex(site), object=raw.hex(), et_rel=member, code=code.hex(), map_member=Path(name).name,
                live_sections=total, fields=facts, frame=frame, unwind=unwind, image_sha256=image_sha)


def gather(folder, target, library, logs):
    name = folder.name
    image = c.base.Link(folder/'probe')
    image_sha = sha(image.elf.data)
    files = code_members(folder)
    full = name == 'vec3'
    with TemporaryDirectory(dir=folder) as tmp:
        for i, file in enumerate(files):
            os.link(file, Path(tmp)/f'group.{i:04d}.o')
        records = c.refs.windows(Path(tmp), target, ALL if full else STARTS, library)
    text = (folder/'link.map').read_text()
    lookup = members_for_map(files, text)
    rows, links = [], []
    print(name, image_sha, len(files), 'ThinLTO cache objects', flush=True)
    for site, row in active(records, image, full):
        del row['body']  # Never preserve the classifier's overlay of observed target operands.
        row['harness'] = HERE.name+'/'+name
        c.verify.check(target, row)
        function = special if int(row['start'], 16) in (TX, *ARMS[2:]) else linked
        item = function(image, target, row, site, lookup, folder, image_sha)
        print(name, row['start'], hex(site), item['et_rel']['member'], item['live_sections'],
              c.verify.summary([row]), flush=True)
        rows.append(row)
        links.append(item)
    hashes = {}
    for filename in ('archive.cmd', 'application.cmd', 'compiler.log', 'link.map'):
        content = (folder/filename).read_bytes()
        hashes[filename] = sha(content)
        path = logs/(name+'.'+filename)
        if filename.endswith('.cmd'):
            path.write_bytes(content)
        else:
            if filename == 'link.map':
                excerpt = map_excerpt(text, links)
                if full:
                    base = int(links[4]['fields'][0]['to'], 16)
                    excerpt += ''.join(line for line in text.splitlines(True)
                                       if line.lstrip().startswith(f'{base:x} '))
                content = excerpt.encode()
            save_gzip(path.with_suffix(path.suffix+'.gz'), content)
    return dict(rows=c.scan.portable(rows), links=links, logs=hashes,
                objects={file.name: sha(file.read_bytes()) for file in files})


def main():
    root = Path(sys.argv[1])
    evidence = root/'evidence'
    logs = evidence/'logs'
    logs.mkdir(exist_ok=True)
    target = c.refs.Target()
    require(sha(target.elf.data) == NODE, 'node digest')
    library = c.refs.placer.library()
    require(sys.argv[2:] in ([], ['--positive-only']), 'usage: capture_tx.py work [--positive-only]')
    names = ('vec3',) if sys.argv[2:] else EXPERIMENTS
    data = {name: gather(root/name, target, library, logs) for name in names}
    write(evidence, 'links.json', data)
    write(evidence, 'records.json', data['vec3']['rows'])


if __name__ == '__main__':
    main()
