"""MIT. Follow the vote vector reserve through allocator dispatch."""
from hashlib import sha256
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory

D = Path(__file__).resolve().parent.relative_to(Path.cwd())
base = D.parent/'vote-collector/replay.py'
c = run_path(str(base))
prev = c['prev']
build = prev['build']
# Select the allocator harness for this build only.
build.__globals__['D'] = D
require, node = c['require'], c['NODE']
files = [D/'top.rs', base, c['base'], *prev['FILES'][1:]]
slots = {0x64df580: 0x635a790, 0x64df588: 0x635a7a0, 0x64df590: 0x63577f0,
         0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30}


def main():
    blob = c['inputs'](files, slots)
    with TemporaryDirectory(dir='work') as tmp:
        t = Path(tmp).resolve()
        c['prepare'](t)
        obj = build(t, 'a', 'pic', 70)
        require(obj.read_bytes() == build(t, 'b', 'pic', 70).read_bytes(), 'repeat')
        print('identical objects', sha256(obj.read_bytes()).hexdigest())
        plans = c['plans'](obj)
        path = {v: plans[v] for v in (c['VEC'], c['RESERVE'])}
        path[0x43bd550] = ('11finish_grow', 233, [
            ('GOTPCREL', 'je_rallocx', 0x64df580),
            ('GOTPCREL', 'je_realloc', 0x64df588),
            ('GOTPCREL', 'je_mallocx', 0x64df590), c['MALLOC']])
        c['verify'](obj, blob, path)
        for pair in [(0x64df580, 0x64df588), (0x64df590, 0x64df480)]:
            for a, b in (pair, pair[::-1]):
                va = 0x43bd550 + {0x64df580: 111, 0x64df588: 125,
                                  0x64df590: 168, 0x64df480: 179}[a]
                raw = blob[va-4096:va-4092]
                dest = va + 4 + int.from_bytes(raw, 'little', signed=True)
                require(dest == a and dest != b, 'allocator selection')
                print('rejected slot substitution', hex(va), hex(b))
        prev['tests'](t)
    require(sha256(node.read_bytes()).hexdigest() == c['SHA'], 'final digest')


if __name__ == '__main__':
    main()
