"""Follow the F tuple's second field from each compiled VoteGlobalAction parent."""
import argparse
from collections import defaultdict
import hashlib
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
PARENT = HERE.parent / 'RE-008-i3926-global-vote-53b2db0'
WINDOW_PREFIX = 'node115-re008-vote-auction-field-'
CASES = [(0x53b2db0, 0x543bdd0, 0x53a80b0, 'buffered'),
         (0x53b52a0, 0x543b700, 0x53a87b0, 'vector')]


def analyze(base, control):
    spec = importlib.util.spec_from_file_location('vote', PARENT / 'census.py')
    vote = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vote)
    image = vote.Image(vote.NODE.read_bytes())
    check, compare, sha = vote.require, vote.compare, vote.digest
    funcs, shared = defaultdict(list), {}
    for p in sorted(base.glob('out/x86_64-unknown-linux-gnu/release/deps/wave5_direct_ser-*.rcgu.o')):
        if p.read_bytes()[:4] == b'\x7fELF':
            fs, data = vote.read_object(p)
            shared.update(data)
            for name, body, fields in fs:
                funcs[name].append((body, fields))
    parents = [(b, f) for name, rows in funcs.items() if 'VoteGlobalAction' in name
               for b, f in rows if b == (PARENT / 'bodies.bin').read_bytes()]
    check(len(parents) == 2, 'parent code')
    print('RE-008 #3926 node115', vote.SHA, 'reversed labels control', control)
    archive, records = bytearray(), []
    for parent, va, params, writer in CASES:
        site = 5729
        check(image.body(parent)[site-1] == 0xe8 and image.operand(parent, site) == va, writer)
        # Parent machine code is shared. Pair by the different sizes of the
        # tuple field reached through the object relocation, never symbol hash.
        candidates = []
        for b, f in parents:
            (sym,) = [v for r, (kind, v) in f if r['offset'] == site and r['kind'] == 4
                      and kind == 'symbol' and 'SerializeTupleVariant' in v]
            ((body, fields),) = funcs[sym]
            if (len(body) > 300) == (writer == 'vector'):
                candidates.append((b, f, body, fields))
        ((b, f, body, fields),) = candidates
        counts, _, _, helpers = vote.inspect(image, parent, b, f, shared, funcs)
        print(hex(parent), 'site', hex(parent+site-1), 'helper counts', dict(counts))
        target = image.body(va)
        rels = [r for r, _ in fields]
        print(hex(va), writer, 'compiled', len(body), sha(body), 'target', len(target), sha(target))
        if control:
            if writer == 'buffered':
                check(len(body) == 218 and len(target) == 212, 'control size')
            else:
                diffs = compare(body, target, rels)['non_relocation_difference_offsets']
                check(diffs == [53, 147], diffs)
                print('control offsets', [(i, chr(body[i]), chr(target[i])) for i in diffs])
            continue
        result = compare(body, target, rels)
        check(result['relocation_qualified'] and len(rels) == 6, result)
        print('raw', result['raw_equal_bytes'], 'non-relocation', result['non_relocation_bytes'])
        edges, placed, masked = [], bytearray(body), set()
        for r, (kind, v) in fields:
            i = r['offset']
            check(r['addend'] == -4 and body[i:i+4] == bytes(4), r)
            masked.update(range(i, i+4))
            if kind == 'bytes':
                dest = {'44': 0x9249ed, '45': 0x9249ee}[v]
                check(r['kind'] == 2 and image.at(dest, 1).hex() == v, v)
                edge = dict(literal=chr(int(v, 16)))
            else:
                check(kind == 'symbol' and r['kind'] == 4, v)
                (name, dest), = [(k, a) for k, a in [('GasAuctionParams', params),
                    ('do_reserve_and_handle', 0x5963a10), ('write_str', 0x57cf860),
                    ('write_map_len', 0x57ce100)] if k in v]
                check(body[i-1] == (0xe9 if dest == params else 0xe8), name)
                ((local, fixups),) = funcs[v]
                linked = image.body(dest)
                edge = dict(symbol=name, source_length=len(local), target_length=len(linked),
                            source_sha256=sha(local), target_sha256=sha(linked))
                if len(local) == len(linked):
                    edge['comparison'] = compare(local, linked, [a for a, _ in fixups])
                if dest == 0x53a87b0:
                    check(edge['comparison']['relocation_qualified'], 'vector parameter writer')
            check(image.operand(va, i) == dest, r)
            bad = struct.pack('<i', dest+1-va-i-4)
            check(bad != target[i:i+4], 'off-by-one placement')
            placed[i:i+4] = struct.pack('<i', dest-va-i-4)
            edge.update(offset=i, destination=hex(dest))
            edges.append(edge)
            print('+', i, hex(dest), edge.get('symbol', edge.get('literal')),
                  edge.get('source_length', '-'), edge.get('target_length', '-'))
        check(placed == target, 'placement')
        for i in set(range(len(body))) - masked:
            changed = bytearray(body)
            changed[i] ^= 1
            check(not compare(bytes(changed), target, rels)['relocation_qualified'], i)
        try:
            compare(body[:-1], target, rels)
        except ValueError:
            pass
        else:
            raise ValueError('truncation')
        records.append(dict(start=va, end=image.ends[va], label=writer, parent=hex(parent),
                            site=hex(parent+site-1), parent_helpers=helpers,
                            source_offset=len(archive), source_body_sha256=sha(body),
                            target_body_sha256=sha(target), relocations=rels, edges=edges,
                            comparison=result))
        archive.extend(body)
    if control:
        print('reversed tags rejected for both writers')
        return
    summary = vote.summarize([r['comparison'] for r in records])
    print(summary)
    print('PASS both placements, non-field flips and truncations')
    return bytes(archive), dict(target_sha256=vote.SHA, summary=summary, records=records)


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(HERE.parents[2]).as_posix()
    path, report = packet + '/bodies.bin', packet + '/census.json'
    windows = []
    for i, row in enumerate(records):
        a, b = row['start'], row['end']
        windows.append(dict(
            id=WINDOW_PREFIX + f'{a:x}', component='foundation', dependency='vendored-crates', target='node115',
            label=f"RMP SerializeTupleVariant auction field {row['label']} ({a:#x})",
            start=a, end=b, target_body_sha256=row['target_body_sha256'],
            source=dict(path=path, encoding='binary', offset=row['source_offset'],
                        length=b-a, body_sha256=row['source_body_sha256']),
            source_kind='published-crate rebuild (rmp-serde 1.3.0, Rust 1.95.0 ThinLTO)',
            boundary_basis='Complete #115 .text FDE and Rust STT_FUNC',
            evidence=report, relocations=dict(path=report, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, report: census_sha})


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('base', type=Path)
    parser.add_argument('--control', action='store_true')
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    result = analyze(args.base, args.control)
    if result:
        bodies, doc = result
        for name, data in [('bodies.bin', bodies), ('census.json', (json.dumps(doc, separators=(',', ':'))+'\n').encode())]:
            print(name, hashlib.sha256(data).hexdigest())
            if args.record:
                (HERE / name).write_bytes(data)
            else:
                if (HERE / name).read_bytes() != data:
                    raise ValueError(name)
