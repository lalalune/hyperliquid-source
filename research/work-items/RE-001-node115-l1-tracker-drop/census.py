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

WINDOW_PREFIX = 'node115-l1-tracker-drop-'
SHARDS = {'rust-core':'research/byte-windows/dep-rust-core-02.json'}


def build_delta(records,bodies_sha,census_sha):
    if not bodies_sha or not census_sha: raise ValueError('empty evidence sha')
    path = HERE.relative_to(ROOT).as_posix()
    proof = path+'/census.json'
    source = path+'/bodies.bin'
    rows = []
    cases = [(0x4875820,0x4875da1,'FeeTracker','rust-core')]
    for i,((a,b,ty,owner),r) in enumerate(zip(cases,records,strict=True)):
        if not (r['start']==a and r['end']==b and r['relocation_qualified'] and ty in r['symbol'] and 'drop_in_place' in r['symbol']):
            raise ValueError(ty)
        rows.append(dict(id=WINDOW_PREFIX+f'{a:x}',component='fees',dependency=owner,
            target='node115',start=a,end=b,target_body_sha256=r['target_body_sha256'],
            label=f'core::ptr::drop_in_place::<{ty}> ({a:#x})',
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
    entries = result['windows'][-1:]
    pins = result['evidence_sha256']
    prior = [w for w in reg['windows'] if w['id'].startswith(WINDOW_PREFIX)]
    if prior and (len(prior)!=1 or not pins.items()<=reg['evidence_sha256'].items()):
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
