"""Numeric syntax error construction through both copies of the reader."""
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
common = runpy.run_path(str(here.parent/'string-buffer-words/check.py'))
image = common['image']
common['inspect_target']([
    (0x1700040,0x17001c7,'0f0a6e5198b3c70119cc805ab2e1e6bd9123cd124c71703ac58d3d7abc7b8827'),
    (0x16ffc80,0x16ffce6,'ae39e0e66e5d9b9c9f957ad799cf5bd9d9303e72b5943331879578f47135acb2'),
    (0x17009c0,0x1700a07,'0494e261f29d136410a8a26dca8fd8c32563e0b117b8d3d5397414492a54037a'),
    (0x5c50df0,0x5c50e56,'83c67b4abed261f6a0cb1f41eae54e693e0e17b850afc42942e28f7d6195d76e'),
    (0x5c52670,0x5c526b7,'b54d51c25c2eb01f5a88719676bf12e591861b0384f88f603efad9fda8850c66'),
    (0x5c56920,0x5c569d8,'dd8f59ca2641bd1cb4e8dd2c2b61b12660f9cc9e7c004a7aeb708cdc018b7bbd'),
    (0x5c54800,0x5c54879,'2bc50bcae9da6c3c66381e2a0ae9db4df213bf8b14f35956340107da51e342a5'),
    (0x47562d0,0x4756327,'dc1e3e757c97ccec928fa348ad9281073beda2886e1f26a62ea6bf4919d11ca4'),
    (0x4756570,0x47565c7,'7a61b12eba012a461b66165409a86c39ecb728b97d107d9d358c8470ca740cb7'),
    (0x4756370,0x475656c,'560a8ee72b01e80a9d68e541d143bfe049a9a36de6b76367e9f1ce4097bfc68d'),
    (0x47569d0,0x4756d03,'f38e526d0b1d8d9ac8fcb1045b77ca879a1c420c91e0e756cfbce3b44bc4cceb')
],0x170582a,{0x64e0b08:0x5c54800,0x64eb010:0x64fdc08,0x64fdc08:0x47562d0,
             0x64eb018:0x64fdc00,0x64fdc00:0x4756570,0x64df480:0x6355830})
advance = (0x16ffc80,0x5c50df0)
exact = (0x17009c0,0x5c52670)


def edge(va, op, target):
    start = va-4096
    off = start+len(op)
    assert image[start:off] == op
    assert off+4100+struct.unpack_from('<i',image,off)[0] == target
    print(hex(va),image[start:off+4].hex(),hex(target))


for group, delta in ((advance,38),(exact,22)):
    for va in group:
        edge(va+delta,b'\xe8',0x5c56920)
        edge(va+delta+18,b'\xff\x25',0x64e0b08)
for va,target in [(0x170009b,advance[0]),(0x1700183,exact[0]),(0x16fff95,advance[0]),
                  (0x170061d,exact[0]),(0x1700646,exact[0]),(0x5c51072,advance[1]),
                  (0x5c51d47,exact[1]),(0x5c5264a,exact[1])]:
    edge(va,b'\xe8',target)
assert image[0x5c56945-4096] == image[0x5c56987-4096] == 10
assert image[0x5c54820-4096] == 40

long = b'18446744073709551616'
cases = [(b'01]',1,13,advance[0]),(b'-]\n',2,13,exact[0]),(b'1.\n',2,13,advance[0]),
         (b'1e]\n',3,13,exact[0]),(b'-',1,5,exact[0]),(b'1.',2,5,advance[0]),
         (b'1e309]',5,14,exact[0]),(long+b'.]',21,13,advance[1]),
         (long+b'0'*300+b']',320,14,exact[1]),(b'255]',3,None,None)]
for c in range(256):
    if 48 <= c <= 57:
        continue
    suffix = bytes([c])+b'\n'
    for head,fn in [(b'-',exact[0]),(b'0.',advance[0]),(b'1e+',exact[0]),(long+b'.',advance[1])]:
        cases.append((head+suffix,len(head)+(fn in exact),13,fn))

inputs, expected = [], []
for prefix in [b'',b'\r\n\n\xc3\xa9[',b'\r\t[']+[b'\nX'*k+b'[' for k in (7,8,15,16,31,32,63,64)]:
    for token,used,code,fn in cases:
        data = prefix+token
        inputs.append(f'{len(prefix)} {data.hex()}')
        cursor = len(prefix)+used
        if code is None:
            expected.append(f'{cursor} byte 255')
            continue
        window = data[:cursor+(fn in advance)]
        start = window.rfind(b'\n')+1
        line = 1+window[:start].count(b'\n')
        slot = struct.pack('<Q16sQQ',code,b'\xa5'*16,line,len(window)-start)
        expected.append(f'{cursor} {slot.hex()}')
for rows in common['build'](here/'probe.rs',inputs):
    for i,(got,want) in enumerate(zip(rows,expected)):
        assert got == want,(inputs[i],got,want)
        if i < 10:
            print(inputs[i],got)
    for index in (0,24,32):
        altered = bytearray.fromhex(rows[0].split()[1])
        altered[index] ^= 1
        assert '1 '+altered.hex() != expected[0]
    print('rejected tag, line and column mutations')

# Full target-to-target comparisons. Resolve every disp32, even cleanup.
for (a,b),size,offsets in [(advance,102,[39,58,65,71,84,92,98]),(exact,71,[23,42,53,61,67])]:
    left,right = [image[x-4096:x-4096+size] for x in (a,b)]
    mask = {k+i for k in offsets for i in range(4)}
    diff = {i for i in range(size) if left[i] != right[i]}
    print(hex(a),hex(b),'raw equal',size-len(diff),'of',size,'different',sorted(diff))
    assert diff <= mask and (diff | {0})-mask == {0}
    for k in offsets:
        x,y = [va+k+4+struct.unpack_from('<i',buf,k)[0] for va,buf in [(a,left),(b,right)]]
        print('disp32',k,hex(x),hex(y))
        assert x == y or (x,y) == (0x1704680,0x5c537a0)
