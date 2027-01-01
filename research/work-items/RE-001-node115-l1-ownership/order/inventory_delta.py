"""Join the later catalogue with L1 allocations and both nested switches."""
import csv
import json
from collections import Counter
from pathlib import Path
import sys

import capstone

HERE = Path(__file__).resolve().parent
P = HERE.parent
sys.path.insert(0, str(P))
import inventory as inv
from inventory import own, check, sha, LANE, join

REV = '4c33ea3479e533b46592cb5b0483d155f1b6d9bc'


def run(im, ranges, rows):
    ends = dict(ranges)
    inv.BASE = REV
    reg, digest, _ = inv.catalogue(im, ends)
    edges, incoming, locations, names, slots, _ = inv.graph(im, ends, rows)
    prev, basis, packet = {}, {}, {}
    with (P/'expanded/members.tsv').open() as stream:
        for r in csv.DictReader(stream, delimiter='\t'):
            a = int(r['start'], 16)
            check(a not in prev and ends[a] == int(r['end'], 16), r)
            prev[a], basis[a] = r['component'], r['basis']
            if r['packet'] != '-':
                packet[a] = r['packet']
    for path in ('arguments/comparison.json', 'arguments/outcome.json', 'order/comparison.json', 'order/risk.json'):
        doc = json.loads((P/path).read_bytes())
        check(doc['sha256'] == own.SHA, path)
        for r in doc['records']:
            a, off = r['start'], im.offset(r['start'])
            check(ends[a] == r['end'] and r['relocation_qualified'] and
                  im.data[off:off+ends[a]-a].hex() == r['target_hex'], hex(a))
            packet[a] = 'reloc'
    owners = dict(prev)
    for a, (owner, _, dep) in reg.items():
        owners[a] = owner
        if prev.get(a) != owner:
            basis[a] = 'dependency' if dep else 'catalogue'
    for a in (0x3d526f0, 0x46dd7b0):
        check(a not in reg, hex(a))
        owners[a], basis[a] = 'library-shape', 'callback'
    for ref, body in [(0x41c6910, 0x41cad80), (0x41c6920, 0x41c9b70)]:
        check((ref, 'A') in edges[0x46ef710] and (body, 'B') in edges[ref]
              and body not in reg and body not in prev and body in packet, hex(body))
        owners[body], basis[body] = 'action-wire', 'Display'
    check({(0x44dbe80, 'A'), (0x44dbf70, 'A')} <= edges[0x41c9b70], 'callbacks')
    check(owners[0x3bfa110] == owners[0x3ddbb40] == 'risk' and 0x3674a40 not in owners and
          (0x3ddbb40, 'B') in edges[0x3bfa110] and (0x3674a40, 'B') in edges[0x3ddbb40] and
          (0x3cebeb0, 'B') in edges[0x3674a40] and
          {0x3bfa110, 0x3ddbb40, 0x3674a40} <= packet.keys(), 'refresh chain')
    owners[0x3674a40], basis[0x3674a40] = 'risk', 'per-user refresh'
    stops = set(owners) | {0x451b950}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    stats, shapes, frontier, roots = {}, {}, set(), set()
    out = ['owner\tstart\tend\tprior\tbasis\tcatalogue\tpacket\tshape\txref\tdata_slots\tlocations\tdecoder']
    for c in LANE:
        starts = {a for a, owner in owners.items() if owner == c}
        check(not starts & roots, 'overlap')
        roots.update(starts)
        b, f, t = (set(inv.walk(starts, edges, stops, mode))-stops for mode in ('B','BAPV','BAPVT'))
        check(b <= f <= t, c)
        frontier.update(t)
        counts, local = Counter(), set()
        for a in sorted(starts):
            pos = im.offset(a)
            norm, complete = inv.classes.normalize(md, im.data[pos:pos+ends[a]-a], a)
            check(complete, hex(a))
            shape = shapes.setdefault(sha(norm), a)
            local.add(shape)
            status = reg[a][1] if a in reg else '-'
            counts[status if a in reg else packet.get(a, 'open')] += 1
            links = sorted((owners.get(n) != c, k.startswith('T'), f'{d}{n:x}:{k}')
                           for d, graph in [('from', incoming), ('to', edges)]
                           for n, k in graph.get(a, ()) if n != a)
            out.append('\t'.join([c, hex(a), hex(ends[a]), prev.get(a, '-'), basis[a],
                                  status, packet.get(a, '-'), hex(shape), links[0][2] if links else '-',
                                  join(map(hex, slots.get(a, ()))),
                                  join(f'{k}:{p:x}' for k, p in locations.get(a, ())),
                                  join(f'{p:x}:{text}' for p, text in names.get(a, ()))]))
        old = {a for a, owner in prev.items() if owner == c}
        stats[c] = dict(proposed=len(starts), comparisons=counts, shapes=len(local),
                        added=len(starts-old), left=len(old-starts), branches=len(b),
                        more_pointers=len(f-b), tails=len(t-f))
    removed = {hex(a): owners[a] for a in sorted(set(prev)-roots)}
    summary = dict(sha256=own.SHA, snapshot=REV, catalogue_sha256=digest,
                   fdes=len(ends), proposed=len(roots), new=len(roots-set(prev)),
                   excluded=removed, shapes=len(shapes), frontier=len(frontier), components=stats,
                   order_incoming=sorted([hex(a), kind] for a, kind in incoming[0x41c9b70]))
    return {'members.tsv': '\n'.join(out)+'\n', 'summary.json': json.dumps(summary, indent=2, sort_keys=True)+'\n'}


if __name__ == '__main__':
    print(own.SHA, REV)
    for filename, content in run(*own.graph(2)).items():
        if '--write' in sys.argv:
            (HERE/filename).write_text(content)
        check((HERE/filename).read_text() == content, filename)
        print(filename, sha(content.encode()))
