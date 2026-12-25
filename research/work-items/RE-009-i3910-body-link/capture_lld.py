"""Follow the real calls in one reader ELF and retain matching ELF object records."""
from pathlib import Path
from tempfile import TemporaryDirectory
import gzip
import json
import os
import re
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
S = HERE.with_name('RE-009-i3910-spec35')
B = HERE.with_name('RE-009-i3910-pair-cleanup')
sys.path[:0] = [str(S), str(B)]
from collect import SCAN, PROJ, c, capture, write
from extract import BODY

NODE = c.TARGET
STARTS = c.ARCHIVE, c.PAIR, PROJ, BODY
sha, require = c.sha, c.require


def code_members(d):
    paths = []
    for file in sorted((d/'cache').glob('llvmcache-*')):
        if not file.is_file():
            continue
        with file.open('rb') as source:
            head = source.read(20)
        if head[:4] == b'\x7fELF' and head[16:20] == b'\x01\x00\x3e\x00':
            paths.append(file)
    require(paths, 'missing compiler cache inputs')
    return paths


def selected(records, image, starts):
    roots = [r for r in records if r['symbol'] == SCAN and r['start'] == hex(c.ARCHIVE)]
    root, = roots
    result = [(image.caller(root), root)]
    for start, src, sites in [(c.PAIR, 0, [0x4f9]), (PROJ, 0, [0x4c5]), (BODY, 1, [0x2b, 0x233])]:
        if start not in starts:
            continue
        site, row = result[src]
        refs = [f for f in row['fields'] if f['offset'] in sites]
        require([f['offset'] for f in refs] == sites, 'missing direct call')
        require(all(f['to'] == hex(start) and f['kind'] == 4 and f['delta'] == 0 for f in refs), 'direct edge')
        dest, = {image.destination(site, f['offset'], f['kind'], f['delta']) for f in refs}
        require(dest[1] is None and image.elf.fdes[dest[0]]['end']-dest[0] == refs[0]['compiled']['size'],
                'reached extent')
        candidates = [r for r in records if r['start'] == hex(start) and
                      r['symbol'] == refs[0]['compiled']['function']]
        require(candidates and all(r == candidates[0] for r in candidates), 'ambiguous caller')
        result.append((dest[0], candidates[0]))
    return result


def details(image, site, row, target):
    out = []
    for field in row['fields']:
        item = c.scan.linked_field(image, site, field, target)
        ref = field['compiled']
        if 'function' in ref:
            where = int(item['to'], 16)
            require(image.elf.fdes[where]['end'] - where == ref['size'], 'helper extent')
            body = image.read(where, ref['size'])
            item['linked_sha256'] = sha(body)
            item['masked_sha256'] = sha(c.scan.mask(body, ref['fields']))
            require(item['masked_sha256'] == ref['sha256'], 'wrong live helper')
        out.append(dict(offset=field['offset'], **item))
    return out



def members_for_map(files, text):
    slots, grouped = {}, {}
    for line in text.splitlines():
        if '.lto.libnode115_archive_block-' not in line or ':(.text.' not in line:
            continue
        start, _, size, _, rest = line.strip().split(None, 4)
        member, label = rest.rstrip(')').split(':(', 1)
        slot = int(start, 16), int(size, 16)
        slots[slot] = member, label
        grouped.setdefault(member, set()).add((label, slot[1]))
    indexed = {}
    for file in files:
        obj = c.refs.uc.Object(file.read_bytes())
        indexed[file] = {(obj.section_name(i), item[5]) for i, item in enumerate(obj.sh)
                         if obj.section_name(i).startswith('.text.')}
    # Linker labels are logical LTO member names. Match *all* live text contributions
    # of the member to a single cache object. Never select a duplicate by byte score.
    def lookup(site, size):
        name, sec = slots[site, size]
        want = grouped[name]
        candidates = [key for key, labels in indexed.items() if want <= labels]
        require(len(candidates) == 1, f'{site:#x} ambiguous cache member {len(candidates)}')
        return name, sec, candidates[0], len(want)
    return lookup


def linked(image, target, row, site, lookup, folder, image_sha):
    name, sec, file, total = lookup(site, row['bytes'])
    with TemporaryDirectory(dir=folder) as tmp:
        os.link(file, Path(tmp)/(file.name+'.o'))
        obj = capture.object_record(Path(tmp), row)
    require(sec == obj['section'], 'wrong section')
    body = image.read(site, row['bytes'])
    require(c.scan.mask(body, [f['offset'] for f in row['fields']]).hex() == obj['bytes'], 'relaxation')
    return dict(start=hex(site), object=obj['bytes'], et_rel=obj, code=body.hex(),
                map_member=Path(name).name, live_sections=total, fields=details(image, site, row, target),
                frame=c.base.frame(image, site), unwind=c.unwind(image.elf.frame(site)), image_sha256=image_sha)


def gather(folder, target, library):
    name = folder.name
    image = c.base.Link(folder/'probe')
    image_sha = sha(image.elf.data)
    files = code_members(folder)
    starts = STARTS[:3] if name in ('plain','keepref') else STARTS
    with TemporaryDirectory(dir=folder) as tmp:
        for i, file in enumerate(files):
            os.link(file, Path(tmp)/f'group.{i:04d}.o')
        records = c.refs.windows(Path(tmp), target, starts, library)
    lookup = members_for_map(files, (folder/'link.map').read_text())
    rows, links = [], []
    print(name, image_sha, len(files), 'ThinLTO cache objects', flush=True)
    for site, row in selected(records, image, starts):
        del row['body']  # Discard the classifier's overlay of observed displacements.
        row['harness'] = HERE.name+'/'+name
        c.verify.check(target, row)
        item = linked(image, target, row, site, lookup, folder, image_sha)
        print(name, row['start'], hex(site), item['et_rel']['member'], item['live_sections'],
              c.verify.summary([row]), flush=True)
        rows.append(row)
        links.append(item)
    logs = {f: sha((folder/f).read_bytes()) for f in ('archive.cmd', 'application.cmd', 'compiler.log', 'link.map')}
    return dict(rows=c.scan.portable(rows), links=links, logs=logs,
                objects={file.name: sha(file.read_bytes()) for file in files})


def main():
    folder = Path(sys.argv[1])
    target = c.refs.Target()
    require(sha(target.elf.data) == NODE, 'node digest')
    lib = c.refs.placer.library()
    all_data = {name: gather(folder/name, target, lib) for name in (sys.argv[2:] or ['plain', 'early', 'joint', 'keepref'])}
    write(folder/'evidence', 'links.json', all_data)
    if 'joint' in all_data:
        write(folder/'evidence', 'records.json', all_data['joint']['rows'])


if __name__ == '__main__':
    main()

