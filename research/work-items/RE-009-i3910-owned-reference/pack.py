"""Retain full records for both accepted and rejected candidate builds."""
import json
from pathlib import Path


def load(name, fname="records.json"):
    return json.loads((Path(name)/fname).read_text())


def write(path, rows):
    Path(path).write_text(json.dumps(rows, indent=2, sort_keys=True) + '\n')


accepted = load("internal") + load("hs6") + load("o2m")
if [r['start'] for r in accepted] != ['0x16961b0','0x1696780','0x57c4420','0x57c6530']:
    raise ValueError('incomplete producer set')
write('records.json', accepted)
write('chain.json', load('hs6','chain.json'))
controls = {k:load(k) for k in ('registration','pie','craw','hb5','hs4','corebase','open2',
                                'open2i','o2u','o2i','o-cold50','o-cold51','o-nodse')}
controls['hb5-chain'] = load('hb5','chain.json')
write('controls.json', controls)
write('drops.json', load('o-lean','drop.json'))
