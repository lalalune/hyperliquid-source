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

WINDOW_PREFIX = 'node115-l1-fee-insert-'
SHARDS = {'vendored-crates':'research/byte-windows/dep-vendored-crates-05.json',
          'rust-core':'research/byte-windows/dep-rust-core-02.json'}


def build_delta(records,bodies_sha,census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    proof = path+'/census.json'
    source = path+'/bodies.bin'
    rows = []
    cases = [(0x4ef16f0,0x4ef1b6a,'indexmap 2.10.0 insert_full','vendored-crates'),
             (0x4aae500,0x4aaf1ec,'rmp-serde tuple any_inner','vendored-crates'),
             (0x4856fc0,0x4857008,'core Result drop_in_place','rust-core'),
             (0x4b34790,0x4b36aaf,'rmp-serde Date-aware any_inner','vendored-crates')]
    for i,((a,b,ty,owner),r) in enumerate(zip(cases,records,strict=True)):
        if not (r['start']==a and r['end']==b and r['relocation_qualified'] and 'FeeUserState' in r['symbol']):
            raise ValueError(ty)
        if r['source_offset'] < 0:
            raise ValueError('negative source offset')
        rows.append(dict(id=WINDOW_PREFIX+f'{a:x}',component='fees',dependency=owner,
            target='node115',start=a,end=b,target_body_sha256=r['target_body_sha256'],
            label=f'{ty}, User and FeeUserState model ({a:#x})',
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
    entries = result['windows'][-4:]
    pins = result['evidence_sha256']
    prior = [w for w in reg['windows'] if w['id'].startswith(WINDOW_PREFIX)]
    if prior and (len(prior)!=4 or not pins.items()<=reg['evidence_sha256'].items()):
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
