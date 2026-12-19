"""Recheck the helper edges in the two independently compiled reader builds."""
from pathlib import Path
import json
import sys

ITEMS = Path('research/work-items')
sys.path.insert(0, str(ITEMS/'RE-010-i3919-exchange-decoder-links'))
from extract import BASE

def recover(run):
    spec = json.loads((ITEMS/'RE-006-book-user-state-194c500/symbols.json').read_text())
    root = Path('work/i83')/run/'x86_64-unknown-linux-gnu/release/deps'
    observed = {}
    for path in sorted(root.glob('*.alt_state_decode-*.rcgu.o.rcgu.o')):
        for name, (_, _, data, rows) in BASE.functions(str(path)).items():
            for market, variant in spec['variants'].items():
                fields = {f['offset']:f for f in variant['fields']}
                for offset in (0xb90, 0x1b1b, 0x1b68, 0x1d38):
                    if name != fields[offset]['code']:
                        continue
                    archived = spec['bodies'][fields[offset]['body']]
                    assert data.hex() == archived['masked']
                    obj = BASE.parse(str(path))
                    refs = {}
                    for i, k, s, add in rows:
                        if k != 4:
                            continue
                        n, _, sh, _, _ = obj['symbols'][s]
                        refs[i] = n or obj['names'][sh].removeprefix('.text.')
                        assert add == -4
                    assert (market,offset) not in observed
                    observed[market,offset] = refs
    lines = []
    for market, variant in spec['variants'].items():
        fields = {f['offset']:f for f in variant['fields']}
        state, optional, result = [observed[market,o] for o in (0xb90,0x1b1b,0x1b68)]
        assert result[7] == fields[0xb90]['code']
        assert state[13] == fields[0x4ee]['code']
        assert state[73] == optional[35]
        assert state[108] == optional[84]
        assert state[137] == observed[market,0x1d38][26]
        assert state[146] == observed[market,0x1d38][34]
        assert state[73] != state[108]
        for name in (result[7],state[13],state[73],state[108],state[137],state[146]):
            lines.append(market+' '+name)
    return lines

if __name__ == '__main__':
    lines = recover('a')
    assert lines == recover('b')
    print(*lines, sep='\n')
