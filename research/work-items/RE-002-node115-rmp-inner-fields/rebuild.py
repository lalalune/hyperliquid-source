"""Test local error cleanup and unique numeric callees in MessagePack dispatchers."""
import argparse
from bisect import bisect_right
from collections import Counter
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
G = runpy.run_path(str(HERE.parent / 'RE-002-node115-rmp-inner-shared-link/rebuild.py'))
S = G['S']
digest, read, require = (S[k] for k in ('digest', 'read', 'require'))
sys.path.insert(0, str(S['ROOT'] / 'tools'))
from byte_progress import compare

BASE = '046e25a5c8d4a7492ea2fee344d67a0fc3c839abc1a70f438f43453a3b3b6d8a'
SHARED = {
    'partial-code.bin': '2b5d1abaa2932b9545396f58a1648be38a95f173d7478ef5b5c0d0b350ca0290',
    'partial-comparison.json': 'a596c6498703bb186fa35445e7026a7c5259abd11717105a2e146de696280c0a',
}


def encode(data):
    return (json.dumps(data, sort_keys=True, separators=(',', ':')) + '\n').encode()


def local_reference(p, calls, dest, site):
    if site not in calls:
        start = p.ordered[bisect_right(p.ordered, site) - 1]
        if start in p.rows or p.frames[start] < site + 5:
            return False
        data = read(p.text, start, site + 5 - start)
        ins = next((i for i in p.decoder.disasm(data, start) if i.address == site), None)
        if ins is None or ins.size != 5 or ins.mnemonic not in ('call', 'jmp'):
            return False
        calls[site] = site + 5 + struct.unpack('<i', ins.bytes[-4:])[0]
    return calls[site] == dest


def candidates(p, registry):
    # Predict without reading any measured call displacement.
    seen, cleanup, numeric = {}, {}, {}
    for va, row in sorted(p.rows.items()):
        symbol = row['source_symbol']
        if symbol in seen:
            continue
        obj, sym, _, refs = G['source'](p, row)
        seen[symbol] = {}
        for off, kind, addend, ref in refs:
            role, _ = G['classify'](p, obj, sym, kind, ref)
            if role != 'unresolved':
                continue
            owner, target = p.resolve(obj, ref)
            section = owner.get_section(target['st_shndx']).name
            if kind == 4 and '45drop_in_place$LT$rmp_serde..decode..Error$GT$' in section:
                _, _, hits = p.function(obj, ref)
                cleanup[section] = sorted(hits)
                seen[symbol][off] = ('cleanup', section)
            elif kind == 9 and '7any_num17h' in target.name:
                owner, target, hits = p.function(obj, ref)
                if len(hits) != 1:
                    continue
                dest, = hits
                old = registry[dest]
                src = old['source']
                code = (S['ROOT'] / src['path']).read_bytes()
                body = code[src['offset']:src['offset'] + p.frames[dest] - dest]
                require(dest not in p.rows and '7any_num17h' in old['label']
                        and p.frames[dest] == old['end'] and old['relocations'] is None
                        and digest(body) == src['body_sha256'] == old['target_body_sha256']
                        and body == read(p.text, dest, len(body)), 'complete numeric placement')
                unlinked = owner.get_section(target['st_shndx']).data()
                require(digest(unlinked) == old['prior_candidate']['source']['body_sha256'],
                        'numeric source section')
                numeric[target.name] = dict(callee=dest, slot=p.slot_for(dest),
                                            unlinked_sha256=digest(unlinked), id=old['id'])
                seen[symbol][off] = ('numeric', target.name)
    helpers, = set(tuple(v) for v in cleanup.values())
    require(len(helpers) == 7 and not set(helpers).intersection(p.rows), 'local helper matches')
    _, direct, _ = S['external_refs'](p.text, p.rows, set(helpers))
    calls, nearest = {}, {}
    for va, row in sorted(p.rows.items()):
        if not any(t == 'cleanup' for t, s in seen[row['source_symbol']].values()):
            continue
        sites = sorted((abs(site - va), dest, site) for dest in helpers for site in direct[dest])
        nearest[va] = next((v, s) for _, v, s in sites if local_reference(p, calls, v, s))
    return seen, cleanup, numeric, nearest


def replay(args):
    baseline = args.registry.read_bytes()
    require(digest(baseline) == BASE, 'pinned input registry')
    windows = json.loads(baseline)['windows']
    registry = {w['start']: w for w in windows if w['target'] == 'node115'}
    rebuilt = G['compare'](args)
    for name, sha in SHARED.items():
        require(digest(rebuilt[name]) == sha and (G['PACKET'] / name).read_bytes() == rebuilt[name],
                'prior shared-field replay')
    partial = rebuilt['partial-code.bin']
    prior = json.loads(rebuilt['partial-comparison.json'])
    records = {r['id']: r for r in prior['records']}
    p, _, _ = G['load'](args.deps, args.tables)
    seen, helpers, numeric, nearest = candidates(p, registry)
    out, rejected = bytearray(), bytearray()
    rows, history, skipped = [], [], []
    counts = Counter()
    for va, row in sorted(p.rows.items()):
        old = registry[va]
        r = records[old['id']]
        n = r['length']
        require(old['id'] == row['id'] and old['end'] == p.frames[va] == va + n,
                'registry start and end')
        if old['source']['body_sha256'] == old['target_body_sha256']:
            require('rmp-recursive-link' in old['evidence'], 'previous recursive proof')
            skipped.append(old['id'])
            continue
        require(old['source']['body_sha256'] == r['unlinked_sha256'] == row['source_body_sha256']
                and r['target_sha256'] == old['target_body_sha256']
                and old['dependency'] == 'vendored-crates', 'census identity')
        body = bytearray(partial[r['offset']:r['offset'] + n])
        target = read(p.text, va, n)
        require(digest(body) == r['sha256'] and digest(target) == r['target_sha256'], 'body digests')
        pending = [f for f in row['relocations'] if f['offset'] in r['unresolved_offsets']]
        require([f['offset'] for f in pending] == r['unresolved_offsets']
                and compare(body, target, pending)['relocation_qualified'], 'prior residual fields')
        proposals = seen[r['symbol']]
        pending_offsets = set(r['unresolved_offsets'])
        require(set(proposals) <= pending_offsets, 'only unresolved offsets')
        remaining, trials = [], []
        for f in pending:
            j = f['offset']
            require(body[j:j+4] == bytes(4) and f['width'] == 4 and f['addend'] == -4,
                    'unplaced field')
            if j not in proposals:
                remaining.append(f)
                continue
            role, name = proposals[j]
            if role == 'cleanup':
                dest, support = nearest[va]
                alternatives = [addr for addr in helpers[name] if addr != dest]
            else:
                dest, support = numeric[name]['slot'], numeric[name]['callee']
                alternatives = []
            def field(addr):
                return struct.pack('<i', addr + f['addend'] - va - j)
            trial = field(dest)
            accepted = trial == target[j:j+4]
            trial_row = dict(offset=j, role=role, name=name, destination=dest, support=support,
                             accepted=accepted, proposed=trial.hex())
            if accepted:
                require(field(dest + 8) != target[j:j+4]
                        and all(field(a) != target[j:j+4] for a in alternatives), 'shift and copies')
                counts['alternate_checks'] += len(alternatives)
                counts[role] += 1
                body[j:j+4] = trial
            else:
                observed, = struct.unpack_from('<i', target, j)
                trial_row['observed_destination'] = observed + va + j - f['addend']
                counts['rejected'] += 1
                trial_row['rejected_offset'] = len(rejected)
                rejected.extend(trial)
                remaining.append(f)
            trials.append(trial_row)
        result = compare(body, target, remaining)
        require(result['relocation_qualified'] and not result['raw_equal'], 'partial only')
        # Every surviving field is necessary. A changed resolved field must fail.
        delta = set(result['raw_difference_offsets'])
        for f in remaining:
            require(delta.intersection(range(f['offset'], f['offset'] + 4)), 'necessary mask')
        changed = bytearray(body)
        j = next(f['offset'] for f in row['relocations'] if f['offset'] not in pending_offsets)
        changed[j] ^= 1
        require(not compare(changed, target, remaining)['relocation_qualified'], 'corrupt placement')
        rows.append(dict(id=row['id'], start=va, end=va+n, source_offset=len(out),
                         source_body_sha256=digest(body), unlinked_sha256=r['unlinked_sha256'],
                         before=r['before'], shared=r['after'], after=result['raw_equal_bytes'],
                         relocations=remaining, trials=trials))
        counts.update(bytes=n, before=r['before'], shared=r['after'], after=result['raw_equal_bytes'],
                      original_fields=len(row['relocations']), shared_pending=len(pending),
                      pending=len(remaining), corrupt_controls=1)
        history.append(old)
        out.extend(body)
    require(len(skipped) == 3 and len(rows) == 864, 'scope')
    require((counts['cleanup'], counts['numeric'], counts['rejected']) == (910, 24, 440)
            and (counts['pending'], counts['after']) == (11768, 1736354), 'placement counts')
    report = dict(target_sha256=S['TARGET'], registry_sha256=BASE, inputs=SHARED, rows=len(rows),
                  placed_sha256=digest(out), rejected_sha256=digest(rejected), numeric=numeric,
                  cleanup=helpers, counts=counts, records=rows, skipped=skipped)
    print(dict(counts))
    return {'comparison.json': encode(report), 'previous.json': encode(history),
            'placed.bin': bytes(out), 'rejected.bin': bytes(rejected)}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('deps', type=Path)
    parser.add_argument('--tables', type=Path, default=G['TABLES'])
    parser.add_argument('--registry', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path)
    args = parser.parse_args()
    for name, data in replay(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, 'replay drift ' + name)
        print(digest(data), name)
