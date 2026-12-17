"""Full five-slot compact accounts, through the residual position lookup."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import settlement as s
import verify as v

img = v.elf.load_image(expected=v.TARGET)
print('node115', v.TARGET)
for start in [0x3914040, 0x4205370, 0x45050e0, 0x44770f0, 0x4203d00, 0x3cd25c0, 0x455cb20, 0x4206f70]:
    a, b = img.exact_fde(start)
    print('FDE', hex(a), hex(b), sha256(img.blob[img.offset(a):img.offset(a)+b-a]).hexdigest())


def cases():
    for i in range(60):
        wanted = (i//5) % 5
        users = []
        for j in range(3):
            rows = []
            for asset in range(5):
                size = 0 if asset == (wanted+1)%5 else -1
                if asset == wanted:
                    size = 10 if j == (i//3)%3 or i%7 == 0 else 2
                rows.append((asset, (asset+i//5+j)%2, 200+asset, size, -3, 4, 5))
            users.append((100+j, rows))
        yield [s.double(0.5)]*5, [20]*5, [s.MIN]*5, users


counts = Counter()
seen = set()
with patch.object(s, 'examples', cases):
    ref = list(s.interpret(img))
    for i, (inputs, output) in enumerate(ref):
        data = list(map(int, inputs.split()))
        _, _, who, asset, n = map(int, output.split()[:5])
        counts['records'] += n
        counts['restricted'] += data[17]
        if who:
            pos = 19+data[18]
            pos += 1+data[pos]
            j, = [j for j in range(3) if data[pos+38*j] == who]
            head = (i+j)%5
            seen.add((head, asset))
            counts['post_wrap'] += int(head+asset >= 5)
            counts['corrections'] += 1
            counts['isolated'] += data[pos+38*j+4+asset*7]
        print('input', i, inputs)
        print('target', output)
    print('counts', counts, 'head-key pairs', len(seen))
    for at, old, new in [(0x4203e96, 1, 2), (0x4203ea5, 0x29, 1), (0x4203fa9, 0x29, 1)]:
        assert img.blob[img.offset(at)] == old
        i = next(i for i, row in enumerate(s.interpret(img, {at: new})) if ref[i] != row)
        print('detected', hex(at), old, new, i)
