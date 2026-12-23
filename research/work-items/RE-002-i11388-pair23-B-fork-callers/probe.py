#!/usr/bin/env python3
"""#11388. Reject or qualify candidate Hyper object bodies with object Location references. MIT."""
import argparse
import collections
import json
import mmap
import struct
from pathlib import Path

from audit import HERE, DIGEST, Image, HYPER, bp, insist, sha

# Connector probe is a separate work item. Other users of the connector are included.
CONNECTORS = {0x159d600, 0x15aeae0, 0x16f6f90, 0x2a64e20, 0x2b11c60}


def cstring(buf, i):
    return buf[i:buf.index(b'\0', i)].decode()


def candidates(blob):
    # Linux ELF64 ET_REL. Resolve PC32 -> Location -> file & line without guessing symbol names.
    insist(blob[:6] == b'\x7fELF\2\1' and struct.unpack_from('<HH', blob, 16) == (1, 62), 'ELF type')
    at, = struct.unpack_from('<Q', blob, 40)
    stride, count, names = struct.unpack_from('<HHH', blob, 58)
    insist(stride == 64 and count > 0, 'section count')
    headers = [struct.unpack_from('<IIQQQQIIQQ', blob, at + i * stride) for i in range(count)]
    def section(i):
        _, _, _, _, off, n, *_ = headers[i]
        return blob[off:off+n]
    names = section(names)
    labels = [cstring(names, h[0]) for h in headers]
    syms = labels.index('.symtab')
    symbols = list(struct.iter_unpack('<IBBHQQ', section(syms)))
    strings = section(headers[syms][6])
    funs = collections.defaultdict(list)
    for sym in symbols:
        if sym[1] & 15 == 2 and sym[5] > 0:
            funs[sym[3]].append(sym)
    loc = {}
    code = {}
    for k, (_, typ, _, _, _, _, link, dest, _, _) in enumerate(headers):
        if typ != 4:
            continue
        insist(link == syms, 'symbol table')
        if dest in funs:
            code[dest] = list(struct.iter_unpack('<QQq', section(k)))
        elif labels[dest].startswith('.data.rel.ro'):
            table = section(dest)
            for off, info, add in struct.iter_unpack('<QQq', section(k)):
                if info & 0xffffffff != 1 or off + 24 > len(table):
                    continue
                _, _, _, symsec, sv, _ = symbols[info >> 32]
                if not 0 < symsec < count or not labels[symsec].startswith('.rodata'):
                    continue
                length, line, col = struct.unpack_from('<QII', table, off+8)
                if 0 < length < 1024 and line > 0 and col > 0:
                    path = section(symsec)[sv+add:sv+add+length]
                    if b'hyper-fork/src/' in path and path.endswith(b'.rs'):
                        name = path.split(b'hyper-fork/')[-1].decode()
                        loc[(dest, off)] = f'{name}:{line}:{col}'
    for sec, rels in code.items():
        for name, _, _, _, pos, size in funs[sec]:
            fields, sites = [], {}
            for off, info, add in rels:
                if not pos <= off < pos + size:
                    continue
                sn, _, _, target, val, _ = symbols[info >> 32]
                kind = info & 0xffffffff
                if kind == 2 and (target, val + add + 4) in loc:
                    sites[off-pos] = loc[(target, val + add + 4)]
                fields.append({'offset': off-pos, 'kind': kind, 'addend': add,
                               'symbol': cstring(strings, sn) or labels[target]})
            if sites:
                body = section(sec)[pos:pos+size]
                insist(len(body) == size, 'truncated STT_FUNC')
                yield {'symbol': cstring(strings, name), 'locations': sorted(set(sites.values())),
                       'bytes': size, 'sha256': sha(body), 'sites': sites,
                       'body': body, 'relocations': fields}


def rank(tags, size, candidate):
    common = tags.intersection(candidate['locations'])
    if not common:
        return (0, 0)
    return (len(common)/len(tags.union(candidate['locations'])), -abs(size-candidate['bytes']))


def probe(path):
    with open('artifacts/node/115/hl-node', 'rb') as f:
        im = Image(mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ))
    baseline = bp.loads_evidence((HERE / 'frames.json').read_bytes())
    insist(baseline['summary']['target_sha256'] == DIGEST, 'target')
    targets = [row for row in baseline['frames'] if row['fork'] == HYPER and int(row['start'],16) not in CONNECTORS]
    fingerprints = {key: sha((path / key).read_bytes()) for key in ('Cargo.lock','Cargo.toml','src/lib.rs')}
    variants = {}
    for lane in ('stock', 'override', 'hyper'):
        pool = list(candidates((path / (lane + '.o')).read_bytes()))
        insist(pool, 'no Hyper Location-bearing compiler functions')
        seen, rows = {}, []
        for row in targets:
            tags = {t for *_, t in row['locations']}
            size = row['bytes']
            body = im.body(int(row['start'],16))
            insist(sha(body) == row['sha256'], 'target bytes')
            ranked = sorted((i for i, c in enumerate(pool) if tags.intersection(c['locations'])),
                            key=lambda i: rank(tags, size, pool[i]), reverse=True)
            exact = [i for i in ranked if set(pool[i]['locations']) == tags]
            aligned = [i for i in ranked if pool[i]['bytes'] == size]
            entry = {'start': row['start'], 'bytes': size, 'shared_location_candidates': len(ranked),
                     'all_equal_location_set_candidates': exact, 'equal_size_candidates': aligned}
            if not ranked:
                result = 'no common source location'
            else:
                result = 'different extents' if exact else 'different source locations'
                entry['closest'] = ranked[0]
            for i in set(exact + aligned + ranked[:1]):
                source = pool[i]
                seen[i] = {k:v for k,v in source.items() if k not in ('body','relocations')}
            for i in aligned:
                source = pool[i]
                seen[i]['relocations'] = source['relocations']
                comp = bp.compare(source['body'], body, source['relocations'])
                entry.setdefault('comparisons', {})[i] = comp
                if comp['relocation_qualified']:
                    result = 'equal fixed bytes'
                elif result != 'equal fixed bytes':
                    result = 'fixed byte mismatch'
            entry['screen'] = result
            rows.append(entry)
        print(lane, len(pool), 'STT_FUNC candidates,',len(rows),'targets,', dict(collections.Counter(x['screen'] for x in rows)))
        variants[lane] = {'object_sha256': sha((path / (lane + '.o')).read_bytes()), 'candidate_count':len(pool), 'selected_sources': dict(sorted(seen.items())), 'targets':rows}
    return {'sha256': DIGEST, 'harness': fingerprints, 'variants': variants}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('work', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report = probe(args.work)
    result = json.dumps(report, separators=(',', ':'))+'\n'
    grid = ['target\tlength\tstock\toverride\thyper']
    variants = report['variants']
    for group in zip(*(v['targets'] for v in variants.values()), strict=True):
        record = [group[0]['start'], str(group[0]['bytes'])]
        for v, x in zip(variants.values(), group, strict=True):
            if 'closest' in x:
                key = x['closest']
                candidate = v['selected_sources'][key]
                record.append(f"{x['screen']} [{key}] {candidate['bytes']} B")
            else:
                record.append(x['screen'])
        grid.append('\t'.join(record))
    screen = '\n'.join(grid) + '\n'
    table = HERE/'probe.tsv'
    if args.write:
        table.write_text(screen)
    else:
        insist(table.read_text() == screen, 'source comparison table changed')
    path = HERE/'probe.json'
    if args.write:
        path.write_text(result)
    else:
        insist(result == path.read_text(), 'candidate set or measurements changed')
