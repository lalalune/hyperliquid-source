"""Document limits of the immediate-reference test, without changing it."""
import hashlib

import refs

# For two accepted writer forms, compare the lengths of their own direct callees.
# These are observations only. They do not enter the 29-caller denominator.
PROBES = (('route', '0x2ddea30'), ('writer', '0x5b0d4b0'))


def capture(target, folder, trials):
    evidence = []
    for name, start in PROBES:
        caller = refs.best([r for r in trials if r['harness'] == 'twin-' + name and r['start'] == start])[0]
        field = next(f for f in caller['fields'] if f['offset'] == 60)
        refs.require(field['class'] == 'code', 'expected immediate writer')
        va, compiled = int(field['to'], 16), field['compiled']
        blobs = [p.read_bytes() for p in sorted((folder / name).glob('*.o')) if 'no-opt' not in p.name]
        build = refs.placer.Build(blobs, None)
        engine = refs.deep.Placer(target.node, build)
        hits = []
        for obj in build.objects:
            for names, sec, offset, size in obj.functions():
                if size != compiled['size'] or refs.plain(sorted(names)[0]) != compiled['function']:
                    continue
                raw, masks = obj.body(sec, offset, size)
                if hashlib.sha256(refs.raw_equal.closure.masked(raw, masks)).hexdigest() != compiled['sha256']:
                    continue
                direct = []
                for at, (kind, index, add) in sorted(obj.relocations(sec).items()):
                    if not offset <= at < offset + size or kind != refs.placer.PLT32:
                        continue
                    delta, ref = refs.compiled(engine, obj, index, add, (obj, sec, offset, va))
                    if 'function' not in ref:
                        continue
                    to, imported = target.destination(va, at - offset, kind, delta)
                    if not imported and to in target.elf.fdes:
                        direct.append(dict(offset=at-offset, kind=kind, delta=delta, to=hex(to),
                                           target_bytes=target.elf.fdes[to]['end'] - to,
                                           function=ref['function'], compiler_bytes=ref['size']))
                hits.append(dict(harness=caller['harness'], start=start, writer=field['to'],
                                 raw=raw.hex(), children=direct))
        refs.require(len(hits) == 1, name + ' writer form')
        evidence.append(hits[0])
    return evidence


def check(target, trials, evidence):
    refs.require([(r['harness'], r['start']) for r in evidence] ==
                 [('twin-' + name, start) for name, start in PROBES], 'writer diagnostic scope')
    for row in evidence:
        caller = refs.best([r for r in trials if r['harness'] == row['harness'] and r['start'] == row['start']])[0]
        field = next(f for f in caller['fields'] if f['offset'] == 60)
        refs.require(field['class'] == 'code' and field['to'] == row['writer'], 'caller -> writer')
        raw, ref = bytes.fromhex(row['raw']), field['compiled']
        masked = refs.raw_equal.closure.masked(raw, [(k, 4) for k in ref['fields']])
        refs.require(len(raw) == ref['size'] and hashlib.sha256(masked).hexdigest() == ref['sha256'], 'writer body')
        va = int(row['writer'], 16)
        for child in row['children']:
            k = child['offset']
            refs.require(k in ref['fields'] and child['kind'] == refs.placer.PLT32, 'child offset or kind')
            to, imported = target.destination(va, k, child['kind'], child['delta'])
            refs.require(not imported and hex(to) == child['to'] and
                         target.elf.fdes[to]['end'] - to == child['target_bytes'], 'writer child')
        misses = [(r['offset'], r['compiler_bytes'], r['target_bytes']) for r in row['children']
                  if r['compiler_bytes'] != r['target_bytes']]
        refs.require(misses, 'missing deeper negative')
        print('LIMIT', row['harness'], row['writer'], 'child (offset, compiler B, target B)', misses)
