#!/usr/bin/env python3
"""Unwind verdicts for functions of the staking list that no shared ledger holds, from compiled records that are kept as bytes. See README.md.

  verify.py               compute every row of results.tsv again from the committed records and node #115, then refuse changed inputs
  verify.py --extract     compiled.jsonl from the objects that RE-001-i3928-staking-list-data/recipes.py keeps in work/staking-list-objects
  verify.py --write       results.tsv

tools/unwind_registry.py reads results.tsv; no row rests on a verdict that another packet only states. Nothing is run. New code, MIT.
"""
import csv
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
ITEMS = ROOT / 'research/work-items'
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_registry as registry  # noqa: E402

uc, require = registry.uc, registry.require
COLUMNS = 'start result record basis source'.split()


def rows(path):
    with path.open(encoding='utf-8') as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def json_of(path):
    return json.loads((ITEMS / path).read_text())


def stakes(path):
    """RE-002-node115-serde-l1-vote-stakes keeps the FDE, CIE and exception table of its object. The table has no type entry."""
    d = json_of(path)
    return registry.compiled_frame({'fde': d['cfi']['source_fde'], 'cie': d['cfi']['source_cie'], 'cie_relocations': [[19, 2, 'DW.ref.rust_eh_personality', -4]],
                                    'lsda': d['lsda'], 'lsda_relocations': []})


def pairs(path):
    """RE-009-node115-abci-rmp-pairs keeps the parsed frame of its object; there is no exception table."""
    f, = [r['object_frame'] for r in json_of(path)['records'] if r['start'] == 0x25d9350]
    return {**f, 'cfa': bytes.fromhex(f['cfa']), 'cie': bytes.fromhex(f['cie'])}


def copied(start, path):
    """A copy that the registry matches with the compiled body of its origin has the origin's compiled record, kept as a digest."""
    row, = [r for r in json_of(path)['records'] if r['start'] == start]
    source, origin = row.get('compiled_source') or row['source'], row['origin_start']
    require(row['relocation_qualified'] and row['equal_non_relocation_bytes'] == row['non_relocation_bytes'] and row['end'] - start == source['length'], f'{start:#x} is a copy')
    body = (ROOT / source['path']).read_bytes()[source['offset']:source['offset'] + source['length']]
    require(registry.hashlib.sha256(body).hexdigest() == source['body_sha256'], f'{start:#x} compiled body')
    return origin


def compiled():
    path = HERE / 'compiled.jsonl'
    rows = [json.loads(line) for line in path.read_text().splitlines()] if path.is_file() else []
    assert len({r['start'] for r in rows}) == len(rows), 'duplicate compiled start'
    return {r['start']: r for r in rows}


def digest_of(row, built, given):
    """16-digit hash of the compiled record behind a row of sources.tsv."""
    start, path = int(row['start'], 16), row['source']
    if row['basis'] == 'copy':
        origin = copied(start, path)
        if origin in built:
            return registry.frame_digest(registry.compiled_frame(built[origin]))
        return given[origin]
    if row['basis'] == 'built':
        return registry.frame_digest(registry.compiled_frame(built[start]))
    return registry.frame_digest({'stakes': stakes, 'pairs': pairs}[row['basis']](path))


def padded(target, start, digest, built):
    """The record equals the node's when the four end-of-object bytes are left out on both sides."""
    frame = target.frame(start)
    for cfa in (frame['cfa'] + bytes(4), frame['cfa'][:-4] if frame['cfa'].endswith(bytes(4)) else None):
        if cfa is not None and registry.frame_digest({**frame, 'cfa': cfa}) == digest:
            return True
    return False


def table(target, built, given):
    out = []
    for row in rows(HERE / 'sources.tsv'):
        start = int(row['start'], 16)
        digest = digest_of(row, built, given)
        result = 'equal' if digest == registry.frame_digest(target.frame(start)) else 'padding' if padded(target, start, digest, built) else 'differs'
        out.append([row['start'], result, digest, row['basis'], row['source']])
    return out


def given():
    """Compiled records of the origins, from the capture of RE-002-i11364-staking-unwind-115."""
    return {int(r['start'], 16): r['compiled_record'] for r in rows(ITEMS / 'RE-002-i11364-staking-unwind-115/results.tsv')}


def text(body):
    return '\n'.join('\t'.join(r) for r in [COLUMNS, *body]) + '\n'


def extract():
    spec = importlib.util.spec_from_file_location('unwind_extract', ITEMS / 'RE-002-node115-unwind-data-windows/extract.py')
    ex = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ex)
    same = ex.unwind.same_code
    ex.unwind.same_code = lambda body, masks, code: len(body) - sum(w for _, w in masks) >= ex.compare.WEAK and same(body, masks, code)
    target, asked = uc.load_target(), {}
    for row in rows(HERE / 'sources.tsv'):
        if row['basis'] == 'built':
            frame = target.frame(int(row['start'], 16))
            asked.setdefault(ex.compare.digest(frame), []).append(int(row['start'], 16))
    found = {}
    for folder in sorted((ROOT / 'work/staking-list-objects').iterdir()):
        for start, row in ex.records([p.read_bytes() for p in sorted(folder.iterdir())], asked, target).items():
            found.setdefault(start, {**row, 'build': folder.name})
    (HERE / 'compiled.jsonl').write_text(''.join(json.dumps(found[s], separators=(',', ':')) + '\n' for s in sorted(found)))
    print('kept', ' '.join(map(hex, sorted(found))), '| left', ' '.join(hex(s) for v in asked.values() for s in v if s not in found))


def controls(target, built, known):
    """Changed records are refused: one flipped byte in the frame program or the exception table, and one changed digest."""
    refused = 0
    for start, row in built.items():
        for key in ('fde', 'lsda'):
            if row[key]:
                at = len(row[key]) - 9 if key == 'fde' else 11
                bad = {**row, key: row[key][:at] + f'{int(row[key][at], 16) ^ 1:x}' + row[key][at + 1:]}
                try:
                    digest = registry.frame_digest(registry.compiled_frame(bad))
                except ValueError:
                    digest = None
                require(digest != registry.frame_digest(target.frame(start)), f'{start:#x}: a changed {key} is accepted')
                refused += 1
    for start in (0x518c2b0, 0x2c68bb0):
        bad = dict(known)
        bad[start] = f'{int(known[start], 16) ^ 1:016x}'
        require(any(r[1] == 'differs' for r in table(target, built, bad)), 'a changed digest is accepted')
        refused += 1
    return refused


def main(argv):
    if argv == ['--extract']:
        return extract()
    target, built, known = uc.load_target(), compiled(), given()
    body = table(target, built, known)
    if argv == ['--write']:
        (HERE / 'results.tsv').write_text(text(body))
    require((HERE / 'results.tsv').read_text() == text(body), 'results.tsv does not follow from the records')
    for start, result, digest, basis, _ in body:
        require(result in ('equal', 'padding'), f'{start} differs')
        print(start, result, digest, basis)
    print(controls(target, built, known), 'changed records refused')


if __name__ == '__main__':
    main(sys.argv[1:])
