"""Record the real ET_REL inputs, direct call targets and linked bytes before scoring."""
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name('RE-009-i3910-scan-pair')))
import check as c
import capture

PROJ = 0x231bc30
CASES = ('stock', 'explicit', 'dce', 'adce')
LOCATIONS = (c.ARCHIVE, c.PAIR, PROJ)
SCAN = '_ZN21node115_archive_block6reader11BlockReader4scan'
FROM = '_ZN5alloc3vec16in_place_collect18from_iter_in_place'


def write(folder, name, value):
    (folder / name).write_text(json.dumps(value, separators=(',', ':'))+'\n', encoding="utf-8")


def negative(folder, image, edge, linked):
    """No target-compatible record exists here. Save the reached object and its actual frame."""
    ref = edge['compiled']
    where = int(linked['to'], 16)
    body = image.read(where, ref['size'])
    c.require(c.sha(c.scan.mask(body, ref['fields'])) == ref['sha256'], 'rejected object')
    # The relocation kinds come from the reached ET_REL body, never from a target window.
    hits = []
    for member in sorted(folder.glob('group.*.o')):
        obj = c.refs.uc.Object(member.read_bytes())
        for names, sec, pos, n in obj.functions():
            if n != ref['size'] or FROM not in map(c.refs.plain, names):
                continue
            raw, _ = obj.body(sec, pos, n)
            if c.sha(raw) != ref['sha256']:
                continue
            fields = [dict(offset=at-pos, kind=kind, delta=add+4)
                      for at, (kind, idx, add) in sorted(obj.relocations(sec).items()) if pos <= at < pos+n]
            hits.append(dict(symbol=FROM, bytes=n, sha256=c.sha(raw), fields=fields))
    row, = hits
    rec = capture.object_record(folder, row)
    return dict(start=hex(where), object=rec['bytes'], et_rel=rec, code=body.hex(),
                unwind=c.unwind(image.elf.frame(where)), frame=c.base.frame(image, where),
                image_sha256=c.sha(image.elf.data))


def siblings(image, dest):
    # Distinct source parsers in the established scan harness. Never score these as new windows.
    machine = c.capstone.Cs(c.capstone.CS_ARCH_X86, c.capstone.CS_MODE_64)
    ctx = {}
    for name, start in image.elf.symbols.items():
        if not name.startswith('_ZN21node115_archive_block6reader11BlockReader') or 'scan' not in name:
            continue
        if c.refs.plain(name) == SCAN or start not in image.elf.fdes:
            continue
        size = image.elf.fdes[start]['end'] - start
        raw = image.read(start, size)
        hits = [i.address-start+1 for i in machine.disasm(raw, start)
                if i.mnemonic == 'call' and i.size == 5 and i.bytes[0] == 0xe8
                and i.address+i.size+int.from_bytes(i.bytes[1:], 'little', signed=True) == dest]
        if hits:
            ctx[name] = dict(start=hex(start), code=raw.hex(), fields=hits)
    return ctx


def gather(folder, t, library):
    image = c.base.Link(folder / 'probe')
    found = c.refs.windows(folder, t, LOCATIONS, library)
    root, = [row for row in found if row['symbol'] == SCAN]
    by_offset = {f['offset']: f for f in root['fields']}
    choose = [root]
    for va, off in ((c.PAIR, 0x4f9), (PROJ, 0x4c5)):
        ref = by_offset[off]
        if ref['class'] not in c.refs.SAME:
            continue
        child, = [row for row in found if row['start'] == hex(va) and row['symbol'] == ref['compiled']['function']]
        choose.append(child)
    for row in choose:
        del row['body']  # never use the classifier's target-displacement overlay
        row['harness'] = HERE.name + '/' + folder.name
        c.verify.check(t, row)
    links = [capture.linked(folder, image, row, t) for row in choose]
    if by_offset[0x4c5]['class'] not in c.refs.SAME:
        reached, = [d for d in links[0]['fields'] if d['offset'] == 0x4c5]
        links.append(negative(folder, image, by_offset[0x4c5], reached))
    logs = {name: sha256((folder/name).read_bytes()).hexdigest()
            for name in ('archive.cmd', 'application.cmd', 'compiler.log', 'link.map')}
    print(folder.name, links[0]['image_sha256'], c.verify.summary(choose[:1]), flush=True)
    return dict(rows=c.scan.portable(choose), links=links, readers=siblings(image, int(links[2]['start'], 16)),
                members=len(list(folder.glob('group.*.o'))), logs=logs)


def main():
    work = Path(sys.argv[1])
    dest = work / 'evidence'
    target = c.refs.Target()
    c.require(c.sha(target.elf.data) == c.TARGET, 'node digest')
    lib = c.refs.placer.library()
    packages = {name: gather(work / name, target, lib) for name in (sys.argv[2:] or CASES)}
    write(dest, 'links.json', packages)
    write(dest, 'records.json', packages['dce']['rows'][:1])


if __name__ == '__main__':
    main()
