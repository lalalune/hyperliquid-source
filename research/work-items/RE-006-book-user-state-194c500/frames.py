"""Check the complete reader unwind records against both saved object sets."""
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
sys.path.insert(0, str(ITEMS/'RE-001-node115-foundation-json-time'))
from replay import census, digest, eh_frame_records, unwind

def check(run):
    t = census.Target()
    print(census.SHA)
    cies, frames = eh_frame_records(t.raw)
    source = json.loads((HERE/'symbols.json').read_text())
    windows = json.loads((HERE/'previous.json').read_text())['windows']
    targets = {w['start']:w for w in windows}
    owners = {v['symbol']:k for k,v in source['variants'].items()}
    deps = Path('work/i83')/run/'x86_64-unknown-linux-gnu/release/deps'
    seen = set()
    assert len([f for f in frames if f["start"] in targets]) == len(targets) == 6
    for path in sorted(deps.glob('*.alt_state_decode-*.rcgu.o.rcgu.o')):
        if not any(name.encode() in path.read_bytes() for name in owners):
            continue
        obj = census.Obj(path)
        for fn in obj.funcs:
            if fn[0] not in owners:
                continue
            name = owners[fn[0]]
            assert name not in seen
            seen.add(name)
            for f in frames:
                a = f['start']
                if a not in targets:
                    continue
                w = targets[a]
                assert cies[f['cie']]['personality_slot'] == 0x64efa28
                assert w['end'] == f['end'] == t.fde[a] == a + len(fn[1])
                assert digest(fn[1]) == w['source']['body_sha256']
                assert digest(t.read(a, len(fn[1]))) == w['target_body_sha256']
                _, bad, _ = census.operand_check(t, obj, fn, a)
                assert not bad
                table = bytes.fromhex(unwind(t, f, obj, fn))
                print(name, hex(a), hex(f['end']), hex(f['cie']), hex(f['fde']), hex(f['lsda']), len(table), digest(table))
    assert seen == set(owners.values()) and len(seen) == 2

if __name__ == '__main__':
    check(sys.argv[1])
