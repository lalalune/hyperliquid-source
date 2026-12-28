"""Use the census registrar to check the delta before adding it to the vendored shard."""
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

WINDOW_PREFIX = 'node115-l1-insert-questions-'
SHARD = 'research/byte-windows/dep-vendored-crates-05.json'


def build_delta(records,bodies_sha,census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    proof = path+'/census.json'
    source = path+'/bodies.bin'
    rows = []
    cases = [(0x4ee94e0,0x4ee9b76,'SettledQuestionSpec','exchange'),
             (0x4eeccf0,0x4eed415,'PerpUserState','orderbook'),
             (0x4ef1b70,0x4ef2281,'QuestionSpec','exchange')]
    for i,((a,b,ty,owner),r) in enumerate(zip(cases,records,strict=True)):
        if not (r['start']==a and r['end']==b and r['relocation_qualified'] and ty in r['symbol']):
            raise ValueError(ty)
        rows.append(dict(id=WINDOW_PREFIX+f'{a:x}',component=owner,dependency='vendored-crates',
            target='node115',start=a,end=b,target_body_sha256=r['target_body_sha256'],
            label=f'indexmap 2.10.0 insert_full, {ty} model ({a:#x})',
            boundary_basis='Complete #115 .text FDE and rustc 1.95.0 ThinLTO STT_FUNC',
            source_kind='rustc 1.95.0 vendored indexmap monomorphization',evidence=proof,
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
        index.write_text(json.dumps(dict(windows=reg['windows'],evidence_sha256={})), encoding="utf-8")
        census.ROOT = root
        packet = root/'delta'
        packet.mkdir()
        for f in ('census.py','bodies.bin','census.json'):
            (packet/f).symlink_to(HERE/f)
        census.register(packet)
        result = json.loads(index.read_bytes())
    entries = result['windows'][-3:]
    pins = result['evidence_sha256']
    path = ROOT/SHARD
    shard = json.loads(path.read_bytes())
    prior = [w for w in reg['windows'] if w['id'].startswith(WINDOW_PREFIX)]
    if prior:
        if prior!=entries or not all(e in shard['windows'] for e in entries) or not pins.items()<=reg['evidence_sha256'].items():
            raise ValueError('conflicting prior registration')
        return
    if SHARD not in json.loads((ROOT/'research/byte-windows.json').read_bytes())['shards']:
        raise ValueError(SHARD)
    shard['windows'].extend(entries)
    path.write_text(json.dumps(shard,separators=(',',':'))+'\n', encoding="utf-8")
    replace_windows(ROOT,{},reg['evidence_sha256']|pins)


if __name__=='__main__':
    main()
