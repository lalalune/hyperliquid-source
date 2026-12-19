"""Check post-ThinLTO references in each market before applying graph constraints."""
from pathlib import Path
import json
import sys

ITEMS = Path('research/work-items')
sys.path.insert(0, str(ITEMS/'RE-010-i3919-exchange-decoder-links'))
from extract import BASE


def recover(run):
    spec = json.loads((ITEMS/'RE-006-book-user-state-194c500/symbols.json').read_text())
    root = Path('work/i83')/run/'x86_64-unknown-linux-gnu/release/deps'
    wanted = {0x231,0x368,0xc7f,0x2fa,0x3f9,0xb90,0x11ed,0x112f,0xf65,0x11bc,0xc2,0x1b68}
    result = []
    for market, variant in spec['variants'].items():
        fields = {f['offset']:f for f in variant['fields']}
        keys = {fields[k]['code']:k for k in wanted}
        refs = {}
        for path in sorted(root.glob('*.alt_state_decode-*.rcgu.o.rcgu.o')):
            for name, (_, _, data, rows) in BASE.functions(str(path)).items():
                if name not in keys:
                    continue
                key = keys[name]
                assert key not in refs
                assert data.hex()==spec['bodies'][fields[key]['body']]['masked']
                refs[key] = {}
                obj = BASE.parse(str(path))
                for i, kind, index, add in rows:
                    n, _, sh, _, _ = obj['symbols'][index]
                    refs[key][i] = kind, add, n or obj['names'][sh].removeprefix('.text.')
        assert refs.keys()==wanted
        for key, off, target in (
                (0xc7f,0x4bb,0x1b1b), (0xc7f,0x34e,0x4ee), (0xb90,0x11e,0x1b1b),
                (0xb90,0x12a,0x1d38), (0xb90,13,0x4ee), (0x231,0x16b,0x4ee),
                (0x1b68,7,0xb90), (0x2fa,0x1a3,0x1d38), (0x11ed,0xc0,0x3f9),
                (0x2fa,0x701,0x117f), (0x3f9,0x701,0x117f), (0x368,0x833,0x117f)):
            assert refs[key][off]==(4,-4,fields[target]['code'])
            result.append(f'{market} {key:#x}+{off:#x} = reader+{target:#x}')
        for key, off, typ in ((0x231,0xa8,'BookOrderKey'), (0x368,0xb8,'Oid'),
                              (0x2fa,0xa7,'TriggerOrder'), (0x3f9,0xa7,'UntriggeredOrder')):
            k, add, code = refs[key][off]
            assert (k,add)==(9,-4) and typ in code and 'any_num' in code
            result.append(f'{market} {key:#x}+{off:#x} any_num {typ}')
        assert 'UntriggeredOrder' in refs[0x3f9][0x1a3][2]
        assert 'visit_f32' in refs[0xc2][0x53][2]
        vt = refs[0x112f][0x28]
        assert vt == refs[0x11bc][0x28] == refs[0xf65][0x1e] and vt[:2]==(2,-4)
        result.append(f'{market} shared object {vt[2]}')
    return result


if __name__=='__main__':
    a,b = sys.argv[1:]
    out = recover(a)
    assert out==recover(b)
    print(*out,sep='\n')
