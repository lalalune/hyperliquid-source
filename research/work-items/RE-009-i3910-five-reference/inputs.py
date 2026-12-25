#!/usr/bin/env python3
"""Only unplaced definitions and disjoint anchors enter prediction."""
import hashlib
import json
from pathlib import Path
import sys

WORK = Path('research/work-items')
HERE = Path(__file__).resolve().parent


def inputs():
    sources = {}

    def load(packet,file):
        p = WORK/('RE-009-'+packet)/file
        raw = p.read_bytes()
        sources[str(p)] = hashlib.sha256(raw).hexdigest()
        return json.loads(raw)

    # Do not read any scanner registration or earlier placed body.
    source = load('i3910-visitor-reference','inputs.json')
    abi = load('i3923-abci-lthash-arc-link','integrated.json')['rows']
    packet = dict(sources=sources, driver=source['driver'], visitor=source['visitor'],
                  write=source['write'], native=source['native'], functions=source['functions'])
    for name,path in [('account_delete','i3910-account-batch'),('slot_batch','i3923-abci-slot-batch'),
                      ('iterator_drop','i3910-slot-release')]:
        r = load(path,'census.json')['records'][0]
        fields = [[f['offset'],f['symbol'],f['kind'],f.get('addend',-4)]
                  for f in r.get('bindings',r.get('fields'))]
        packet[name] = dict(raw=r.get('object_hex',r.get('unplaced')),fields=fields)
    packet['account_key'] = dict(bytes=abi['0x3d48020']['source_length'],
                                  sha256=abi['0x3d48020']['target_body_sha256'])
    return packet


if __name__=='__main__':
    raw = (json.dumps(inputs(),sort_keys=True,indent=2)+'\n').encode()
    if sys.argv[1:]==['--save']:
        (HERE/'inputs.json').write_bytes(raw)
    if raw!=(HERE/'inputs.json').read_bytes():
        raise ValueError('changed input')
    print('support',hashlib.sha256(raw).hexdigest())
