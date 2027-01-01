"""Use the census registrar to check the delta before adding it to the owning shards."""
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

WINDOW_PREFIX = 'node115-l1-fee-tracker-'
SHARDS = {'vendored-crates':'research/byte-windows/dep-vendored-crates-05.json'}


def build_delta(records,bodies_sha,census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    proof = path+'/census.json'
    source = path+'/bodies.bin'
    rows = []
    cases = [(0x4a95b10,0x4a992c3,'FeeTracker','vendored-crates'),
             (0x4a06570,0x4a0818f,'UserFeeState','vendored-crates'),
             (0x48c18d0,0x48c2d2c,'FeeTrial','vendored-crates')]
    for i,((a,b,ty,owner),r) in enumerate(zip(cases,records,strict=True)):
        if len(r['target_body_sha256']) != 64 or any(c not in '0123456789abcdef' for c in r['target_body_sha256']):
            raise ValueError('malformed target sha256')
        if not (r['start']==a and r['end']==b and r['relocation_qualified'] and ty in r['symbol'] and 'any_inner' in r['symbol']):
            raise ValueError(ty)
        rows.append(dict(id=WINDOW_PREFIX+f'{a:x}',component='fees',dependency=owner,
            target='node115',start=a,end=b,target_body_sha256=r['target_body_sha256'],
            label=f'rmp-serde 1.3.0 any_inner over {ty} ({a:#x})',
            boundary_basis='Complete #115 .text FDE and rustc 1.95.0 ThinLTO STT_FUNC',
            source_kind=f'rustc 1.95.0 {owner} monomorphization',evidence=proof,
            source=dict(path=source,encoding='binary',offset=r['source_offset'],length=b-a,
                        body_sha256=r['source_body_sha256']),
            relocations=dict(path=proof,pointer=['records',i,'relocations'])))
    return dict(windows=rows,evidence_sha256={source:bodies_sha,proof:census_sha})


def main():
    reg = load_registry(ROOT)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        root = Path(tmp)
        index = root/'research/byte-windows.json'
        index.parent.mkdir()
        index.write_text(json.dumps(dict(windows=reg['windows'],evidence_sha256={})))
        census.ROOT = root
        packet = root/'delta'
        packet.mkdir()
        for f in ('census.py','bodies.bin','census.json'):
            (packet/f).symlink_to(HERE/f)
        census.register(packet)
        result = json.loads(index.read_bytes())
    entries = result['windows'][-3:]
    pins = result['evidence_sha256']
    prior = [w for w in reg['windows'] if w['id'].startswith(WINDOW_PREFIX)]
    if prior and (len(prior)!=3 or not pins.items()<=reg['evidence_sha256'].items()):
        raise ValueError('conflicting prior registration')
    for owner,file in SHARDS.items():
        if file not in json.loads((ROOT/'research/byte-windows.json').read_bytes())['shards']:
            raise ValueError(file)
        path = ROOT/file
        shard = json.loads(path.read_bytes())
        new = [w for w in entries if w['dependency']==owner]
        if prior:
            if not all(e in shard['windows'] for e in new):
                raise ValueError(file)
        else:
            shard['windows'].extend(new)
            path.write_text(json.dumps(shard,separators=(',',':'))+'\n')
    if not prior:
        replace_windows(ROOT,{},reg['evidence_sha256']|pins)


if __name__=='__main__':
    main()
