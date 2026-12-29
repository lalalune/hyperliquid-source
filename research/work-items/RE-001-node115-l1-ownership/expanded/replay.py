"""Update the eight ownership proposals with the new typed paths and later catalogue."""
import csv
import json
import sys
from collections import Counter
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd() / 'research/work-items/RE-001-node115-l1-ownership'
sys.path.insert(0, str(ROOT))
import inventory as inv
from inventory import LANE, check, own, sha

REV = '2d65fbbc2e27abef5b81df19bac953bd982b7eb6'


def proposal(im, fdes, rows):
    ends = dict(fdes)
    inv.BASE = REV
    reg, digest, _ = inv.catalogue(im, ends)
    edges, incoming, locations, names, slots, _ = inv.graph(im, ends, rows)
    owners = {a: c for a, (c, _, dep) in reg.items() if not dep}
    basis = dict.fromkeys(owners, 'registry')
    with (ROOT/'members.tsv').open() as stream:
        for r in csv.DictReader(stream, delimiter='\t'):
            a = int(r['start_va'], 16)
            c = r['allocation']
            if c in LANE and c+'=root' in r['paths'].split('|'):
                check(ends[a] == int(r['end_va'], 16) and (a not in reg or owners.get(a) == c), hex(a))
                owners[a] = c
                basis[a] = r['basis'] if a not in reg else 'registry'
    for a, c, source in [(0x25eacf0, 'orderbook', 'pair'), (0x30673b0, 'fees', 'nested')]:
        check(a not in reg and a not in owners, 'duplicate addition')
        owners[a], basis[a] = c, source
    check((0x23209b0, 'V642da20+18') in edges[0x2329ea0] and
          (0x25eacf0, 'B') in edges[0x23209b0], 'Option method')
    check((0x451b950, 'B') in edges[0x30673b0] and (0x31d8560, 'B') in edges[0x451b950]
          and (0x36a5440, 'B') in edges[0x30673b0], 'fee chain')
    packet = {}
    for path, starts in [('', [0x36a5440]), ('tif', [0x51ad190]), ('pair', [0x25eacf0]),
                         ('nested', [0x30673b0, 0x31d8560])]:
        data = json.loads((ROOT/path/'comparison.json').read_text(encoding="utf-8"))
        check(data.get('sha256', data.get('target_sha256')) == own.SHA, path)
        for a in starts:
            o = im.offset(a)
            body = im.data[o:o+ends[a]-a]
            check(a not in reg and a not in packet, 'overlap')
            if path == 'nested':
                row, = [r for r in data['rows'] if r['start'] == hex(a)]
                check(row['sha256'] == sha(body) and row['candidate']['length'] != len(body), hex(a))
                packet[a] = 'extent'
            else:
                row, = [r for r in data['records'] if r['start'] == a]
                check(row['target_hex'] == body.hex() and row['relocation_qualified'], hex(a))
                packet[a] = 'reloc'
    # A dependency can bridge two owned endpoints without becoming an owned root.
    stops = set(owners) | set(reg) | {0x451b950}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    lines = ['component\tstart\tend\tbasis\tregistry\tpacket\tshape\txref\tdata_slots\tlocations\tdecoder']
    shapes, stats, all_open = {}, {}, set()
    for c in LANE:
        roots = {a for a, name in owners.items() if name == c}
        direct = set(inv.walk(roots, edges, stops, 'B'))-stops
        full = set(inv.walk(roots, edges, stops, 'BAPV'))-stops
        extra = set(inv.walk(roots, edges, stops, 'BAPVT'))-stops
        check(direct <= full <= extra, 'edge inclusion')
        all_open.update(extra)
        matches, local = Counter(), set()
        for a in sorted(roots):
            start = im.offset(a)
            body = im.data[start:start+ends[a]-a]
            norm, complete = inv.classes.normalize(md, body, a)
            check(complete, hex(a))
            shape = shapes.setdefault(sha(norm), a)
            local.add(shape)
            match = reg[a][1] if a in reg else '-'
            result = packet.get(a, '-')
            matches[packet.get(a, match if match != '-' else 'open')] += 1
            links = sorted((owners.get(b) != c, k.startswith('T'), f'{direction}{b:x}:{k}')
                           for direction, graph in [('from', incoming), ('to', edges)]
                           for b, k in graph.get(a, ()) if a != b)
            lines.append('\t'.join([c, hex(a), hex(ends[a]), basis[a], match, result, hex(shape),
                                    links[0][2] if links else '-', inv.join(map(hex, slots.get(a, ()))),
                                    inv.join(f'{k}:{p:x}' for k, p in locations.get(a, ())),
                                    inv.join(f'{p:x}:{text}' for p, text in names.get(a, ()))]))
        stats[c] = dict(proposed=len(roots), comparison=matches, shapes=len(local),
                        via_branch=len(direct), more_pointers=len(full-direct), tail_only=len(extra-full))
    summary = dict(target_sha256=own.SHA, revision=REV, catalogue_sha256=digest,
                   distinct_shapes=len(shapes), proposed=len(lines)-1, open_frontier=len(all_open),
                   components=stats)
    return {'members.tsv': '\n'.join(lines)+'\n', 'summary.json': json.dumps(summary, indent=2)+'\n'}


if __name__ == '__main__':
    print(own.SHA, REV)
    for filename, content in proposal(*own.graph(1)).items():
        if '--write' in sys.argv:
            (HERE/filename).write_text(content, encoding="utf-8")
        check((HERE/filename).read_text(encoding="utf-8") == content, filename)
        print(filename, sha(content.encode()))
