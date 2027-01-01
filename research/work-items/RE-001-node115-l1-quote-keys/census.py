"""Use the census registrar to check the delta before adding it to the alloc shard."""
import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
import register_census_delta as census
from byte_progress import load_registry
from byte_windows_io import replace_windows

WINDOW_PREFIX = 'node115-l1-quote-keys-'
SHARD = 'research/byte-windows/dep-rust-alloc-02.json'


def build_delta(records,bodies_sha,census_sha):
    r, = records
    path = HERE.relative_to(ROOT).as_posix()
    proof = path+'/census.json'
    source = path+'/bodies.bin'
    if not (r['start']==0x3d71740 and r['end']==0x3d71a56 and r['relocation_qualified']
            and r['source_body_sha256']==bodies_sha):
        raise ValueError('wrong body')
    entry = dict(id=WINDOW_PREFIX+'3d71740',component='assets',dependency='rust-alloc',target='node115',
                 start=r['start'],end=r['end'],target_body_sha256=r['target_body_sha256'],
                 label='alloc Vec::SpecFromIterNested over status-zero L1Map keys (0x3d71740)',
                 boundary_basis='Complete #115 .text FDE and rustc 1.95.0 ThinLTO STT_FUNC',
                 source_kind='rustc 1.95.0 alloc monomorphization',evidence=proof,
                 source=dict(path=source,encoding='binary',offset=0,length=790,body_sha256=bodies_sha),
                 relocations=dict(path=proof,pointer=['records',0,'relocations']))
    return dict(windows=[entry],evidence_sha256={source:bodies_sha,proof:census_sha})


def main():
    reg = load_registry(ROOT)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        root = Path(tmp)
        index = root/'research/byte-windows.json'
        index.parent.mkdir()
        index.write_text(json.dumps(dict(windows=reg['windows'],evidence_sha256={}), sort_keys=True))
        census.ROOT = root
        packet = root/'delta'
        packet.mkdir()
        for f in ('census.py','bodies.bin','census.json'):
            (packet/f).symlink_to(HERE/f)
        census.register(packet)
        result = json.loads(index.read_bytes())
    entry = result['windows'][-1]
    pins = result['evidence_sha256']
    path = ROOT/SHARD
    shard = json.loads(path.read_bytes())
    prior = [w for w in reg['windows'] if w['id'].startswith(WINDOW_PREFIX)]
    if prior:
        if prior!=[entry] or entry not in shard['windows'] or not pins.items()<=reg['evidence_sha256'].items():
            raise ValueError('conflicting prior registration')
        return
    if SHARD not in json.loads((ROOT/'research/byte-windows.json').read_bytes())['shards']:
        raise ValueError(SHARD)
    shard['windows'].append(entry)
    path.write_text(json.dumps(shard,separators=(',',':'), sort_keys=True)+'\n')
    replace_windows(ROOT,{},reg['evidence_sha256']|pins)


if __name__=='__main__':
    main()
