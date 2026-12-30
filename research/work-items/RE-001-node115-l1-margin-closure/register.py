"""Register two risk and two alloc bodies, keeping every prior allocation."""
import json
import tempfile
from pathlib import Path

from rebuild import ROOT, HERE, check, own, sha, CONVERT, BUILD, COLLECT, DEDUP
from byte_progress import load_registry
from byte_windows_io import replace_windows
import register_census_delta as census

PREFIX = 'node115-l1-margin-closure-'
LABELS = {
    CONVERT: 'MarginTableSerde conversion for ten readers',
    BUILD: 'L1Map tier storage from sorted and deduplicated margin rows',
    COLLECT: 'alloc Vec::SpecFromIterNested from paired snapshot tier iterators',
    DEDUP: 'alloc Vec::dedup_by on margin rows with last equal value retained',
}


def delta(here, labels, prefix, component, dependency, source_kind):
    packet = here.relative_to(ROOT).as_posix()
    doc = json.loads((here/'comparison.json').read_bytes())
    bodies = (here/'bodies.bin').read_bytes()
    check(doc['sha256'] == own.SHA, 'wrong node')
    rows = []
    for i, (a,label) in enumerate(labels.items()):
        rec = doc['records'][i]
        off, size = rec['source_offset'], rec['end']-a
        check(a == rec['start'] and rec['relocation_qualified'] and
              bytes.fromhex(rec['source_hex']) == bodies[off:off+size] and
              sha(bodies[off:off+size]) == rec['source_body_sha256'], 'body')
        item = dict(id=prefix+f'{a:x}', component=component, target='node115',
                    start=a, end=rec['end'], label=f'{label} ({hex(a)})',
                    source_kind='first-party clean-room rebuild',
                    boundary_basis='Complete #115 .text FDE and rustc 1.95.0 ThinLTO STT_FUNC',
                    evidence=packet+'/comparison.json', target_body_sha256=rec['target_body_sha256'],
                    source=dict(path=packet+'/bodies.bin',encoding='binary',offset=off,
                                length=size,body_sha256=rec['source_body_sha256']))
        if rec['relocations']:
            item['relocations'] = dict(path=item['evidence'],pointer=['records',i,'relocations'])
        if i >= 2:
            item.update(dependency=dependency,source_kind=source_kind)
        rows.append(item)
    return rows


def register(here, labels, prefix, component, dependency, source_kind, dep_shard):
    entries = delta(here, labels, prefix, component, dependency, source_kind)
    packet = here.relative_to(ROOT).as_posix()
    reg = load_registry(ROOT)
    pins = reg['evidence_sha256']
    pending = []
    for entry in entries:
        overlaps = [w for w in reg['windows'] if w['target']=='node115'
                    and w['start']<entry['end'] and w['end']>entry['start']]
        check(not overlaps or overlaps == [entry], [w['id'] for w in overlaps])
        if not overlaps:
            pending.append(entry)
    files = ['comparison.json','bodies.bin']
    updates = {packet+'/'+f:sha((here/f).read_bytes()) for f in files}
    if not pending:
        check(updates.items() <= pins.items(), 'pins')
        return
    # Run the existing census registrar in a temporary index. Split only its
    # accepted delta, leaving other shards and inline rows where they were.
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        base = Path(tmp)
        (base/'research').mkdir()
        index = base/'research/byte-windows.json'
        index.write_text(json.dumps(dict(schema_version=1,windows=[],evidence_sha256={})), encoding="utf-8")
        packet = base/'delta'
        packet.mkdir()
        (packet/'bodies.bin').write_bytes((here/'bodies.bin').read_bytes())
        (packet/'census.json').write_text(json.dumps(dict(records=pending)), encoding="utf-8")
        (packet/'census.py').write_text(
            f'WINDOW_PREFIX = {prefix!r}\n'
            'def build_delta(records,bodies_sha,census_sha):\n'
            '    return dict(windows=records,evidence_sha256={})\n', encoding="utf-8")
        census.ROOT = base
        census.register(packet)
        added = json.loads(index.read_bytes())['windows']
        check(added == pending, 'registrar output')
    index = json.loads((ROOT/'research/byte-windows.json').read_bytes())
    for dep, stem in [(False,'fp-'+component),(True,dep_shard)]:
        path = f'research/byte-windows/{stem}.json'
        check(path in index['shards'], path)
        rows = [e for e in added if ('dependency' in e)==dep]
        if rows:
            shard = json.loads((ROOT/path).read_bytes())
            shard['windows'].extend(rows)
            (ROOT/path).write_text(json.dumps(shard,separators=(',',':'))+'\n', encoding="utf-8")
    pins.update(updates)
    replace_windows(ROOT, {}, pins)


if __name__ == '__main__':
    register(HERE, LABELS, PREFIX, 'risk', 'rust-alloc',
             'rustc 1.95.0 alloc monomorphization', 'dep-rust-alloc-02')
