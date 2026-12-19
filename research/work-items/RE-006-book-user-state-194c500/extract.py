"""Describe both specializations before loading any #115 bytes."""
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
sys.path.insert(0, str(ITEMS/'RE-010-i3919-exchange-decoder-links'))
import extract as decoder

def recover(run):
    deps = Path('work/i83')/run/'x86_64-unknown-linux-gnu/release/deps'
    frozen = json.loads((HERE/'previous.json').read_text())['windows']
    bodies, variants = {}, {}
    for path in sorted(deps.glob('*.alt_state_decode-*.rcgu.o.rcgu.o')):
        for name, (_, _, body, _) in decoder.BASE.functions(str(path)).items():
            if 'UserStateSerde' not in name or len(body) != 7583:
                continue
            digest = hashlib.sha256(body).hexdigest()
            assert all(w['source']['body_sha256'] == digest for w in frozen)
            market, = [m for m in ('PerpMarket','SpotMarket') if m in name]
            assert market not in variants
            fields = decoder.described(str(path), name, bodies)
            assert len(fields) == 90
            variants[market] = dict(symbol=name, fields=fields)
    assert len(variants) == 2
    for body in bodies.values():
        body['literals'] = [bytes.fromhex(x).split(b'/home/')[0].hex() for x in body['literals']]
    return dict(bodies=bodies, variants=variants)

if __name__ == '__main__':
    first = recover(sys.argv[1])
    if len(sys.argv) > 2:
        assert first == recover(sys.argv[2])
    print(json.dumps(first, sort_keys=True, separators=(',', ':')))
