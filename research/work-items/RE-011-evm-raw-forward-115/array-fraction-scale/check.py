"""Static RE-011 fraction replay, from repository root."""
import hashlib
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
common = runpy.run_path(str(here.parent/'string-buffer-words/check.py'))
image = common['image']


def powers():
    data = image[0x945558:0x945558+309*8]
    assert data == b''.join(struct.pack('<d', float(10**i)) for i in range(309))
    assert image[0x458ea0:0x458ea8] == data[-8:]
    assert image[0x4559c0:0x4559c8] == struct.pack('<d', -0.0)
    print('309 powers', hashlib.sha256(data).hexdigest())
    return struct.unpack('<309d', data)


def bits(value):
    return struct.unpack('<Q', struct.pack('<d', value))[0]


def compare(cases, oracle):
    expected = [oracle(s) for s in cases]
    for rows in common['build'](here/'probe.rs', [s.hex() for s in cases]):
        for i, (want, got) in enumerate(zip(expected, rows)):
            assert want == got, (cases[i], want, got)
            if i < 9:
                print(cases[i], got)
        altered = rows.copy()
        altered[0] = '0 ' + altered[0].split(' ', 1)[1]
        assert altered != expected
        altered[0] = rows[0][:-1] + str(int(rows[0][-1]) ^ 1)
        assert altered != expected
        print('cursor and payload mutations detected')


def project(s):
    whole, tail = s.split(b'.', 1)
    i = len(whole)+1
    if not tail:
        return f'{i} error 5'
    n = int(whole.lstrip(b'-'))
    k = 0
    lost = False
    while i < len(s) and 48 <= s[i] <= 57:
        d = s[i]-48
        if lost or n > threshold+1 or (n == threshold+1 and d > 5):
            lost = True
        else:
            n = 10*n+d
            k += 1
        i += 1
    if not k and not lost:
        return f'{i} error 13'
    if s[i:i+1].lower() == b'e':
        return f'{i} exp {n} {-k} {int(lost)}'
    v = float(n)
    while k > 308:
        v /= table[308]
        k -= 308
    v /= table[k]
    return f'{i} f {bits(-v if s.startswith(b"-") else v)}'


if __name__ == '__main__':
    common['inspect_target']([
        (0x1700040,0x17001c7,'0f0a6e5198b3c70119cc805ab2e1e6bd9123cd124c71703ac58d3d7abc7b8827'),
        (0x16ffcf0,0x1700032,'728b6d27a0b2a79856a86ea394e6ffdbd2d471bda30c822a0fc0fa1f4be00cf2'),
        (0x5c52460,0x5c525b3,'72148a651f5a7c11e5924a8ca33c63ee01e79581ce5e968e9cb8d4c605a8658f')
    ],0x170582a,{0x64e1330:0x945558,0x64e1338:0x5c52460})
    table = powers()
    threshold = struct.unpack_from('<Q', image, 0x16ffdca+2-4096)[0]
    assert threshold == (2**64-1)//10-1
    cases = [b'-0.0',b'1.',b'1.e',b'1.23E',b'1844674407370955161.5e',
             b'1844674407370955161.6e',b'18446744073709551615.9]',b'2.718,',b'0.0001']
    cases += [prefix+bytes([i]) for prefix in (b'0.',b'-1.2',b'18446744073709551615.123')
              for i in range(256)]
    cases += [sign+b'0.'+b'0'*k+b'5]' for sign in (b'',b'-') for k in range(630)]
    cases += [sign+str(n).encode()+b'.'+str(i).encode()+end
              for sign in (b'',b'-') for n in (threshold,threshold+1,threshold+2,2**64-1)
              for i in range(100) for end in (b'',b'E',b'9999e',b']')]
    compare(cases, project)
