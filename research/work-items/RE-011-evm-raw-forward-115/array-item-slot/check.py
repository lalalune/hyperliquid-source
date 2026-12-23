"""Static delimiter, token dispatch and result writes. Run from repo root."""
from pathlib import Path
import runpy

here = Path(__file__).resolve().parent
common = runpy.run_path(str(here.parent/'string-buffer-words/check.py'))
common['inspect_target']([
    (0x1705750, 0x17058fd, '827af163d883152991f9298e86669cb13b5b0ded3487be69fac83e7191c77835'),
    (0x1705620, 0x170574f, 'aedd38fba86204b23e23a5e2b232b47ff2a01e55e425eff3ec813eaef7944860')
], 0x16ef1a6, {0x64df520: 0x1681da0, 0x64e0900: 0x5c54bd0, 0x64e0910: 0x5c54c30})
image = common['image']


def imm(va, size=1):
    return int.from_bytes(image[va-4096:va-4096+size], 'little')


assert 0x1705767 + imm(0x1705763, 4) - 2**32 == 0x1705620
space = bytes(i for i in range(33) if imm(0x1705647, 8) >> i & 1)
close, comma = imm(0x17056a0), imm(0x17056bc)
eof, after, missing, trailing = [imm(v, 4) for v in (0x170567b,0x1705705,0x170572e,0x170573c)]
assert (space,close,comma,eof,after,missing,trailing) == (b'\t\n\r ',93,44,2,5,7,21)
inputs, expected = [], []


def delimiter(initial, data):
    first = initial
    rest = data.lstrip(space)
    code = None
    if not rest:
        code = eof
    elif rest[0] == close:
        code = 0
    elif first:
        first = 0
    elif rest[0] != comma:
        code = missing
    else:
        rest = rest[1:].lstrip(space)
        if not rest or rest[0] == close:
            code = trailing if rest else after
    consumed = len(data)-len(rest)
    if code is None:
        token = rest[0]
        code = 31 if token == 45 else 32 if (token+208)%256 < 10 else 30
        consumed += code == 31
    inputs.append(' '.join(map(str,[0,initial,*data])))
    expected.append(f'{code} {consumed} {first}')


for initial in (0,1):
    for prefix in (b'',space,b',',space+b','+space):
        for c in [b'']+[bytes([i]) for i in range(256)]:
            delimiter(initial,prefix+c)
routes = len(inputs)
limit = imm(0x1705883,4)
assert limit == imm(0x1705897,4) == 256
for fill in (0xa5,0x5a):
    for kind in [0,1,2,3,2**32+1,2**32+3,2**64-1,None]:
        for payload in [*range(258),2**63,2**64-1]:
            slot = bytearray([fill]*16)
            tag = 0
            if kind is None:
                slot[:2] = imm(0x17057f0,2).to_bytes(2,'little')
            else:
                low = kind % 2**32
                if low in (1,2) and payload < limit:
                    slot[:2] = imm(0x17058a3,2).to_bytes(2,'little')
                    slot[2] = payload
                else:
                    slot[0] = imm(0x1705845)
                    if kind != 3:
                        tag = {1:imm(0x17058e0),2:imm(0x1705892)}.get(low,imm(0x17058b0))
                    slot[8:] = (payload if kind == 3 else 0x1122334455667788).to_bytes(8,'little')
            inputs.append(f'{2 if kind is None else 1} {kind or 0} {payload} {fill}')
            expected.append(f'{tag} {payload if tag else 0} {slot.hex()}')
            if kind is None:
                break
for rows in common['build'](here/'probe.rs',inputs):
    for i,(actual,want) in enumerate(zip(rows,expected)):
        assert actual == want, (inputs[i],actual,want)
    for i in (0,94,258,1029,routes,routes+515,routes+516,routes+782,len(rows)-1):
        print(inputs[i],'=>',rows[i])
    assert rows[94] != '0 1 0'
    assert 'a5'*7 in rows[routes+516]
    assert rows[routes+782].endswith('0200000000000000')
    print(routes,'routes',len(rows)-routes,'slots; rejected consumed bracket, cleared padding and replaced pointer')
