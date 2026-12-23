"""Compare both #115 exponent readers and replay the array path."""
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
fraction = runpy.run_path(str(here.parent/'array-fraction-scale/check.py'))
common = fraction['common']
image = common['image']
a, b = 0x1700420, 0x5c515f0
common['inspect_target']([
    (a,a+648,'f4f9f2bd75f80520902f36cb32a5101d3ba4df5d9f26ca416c7b9b89e8337964'),
    (b,b+648,'3cc4fd8777dcb843093bb953e9a098fcc82412fa80e106cc6980754b4ad01b0c'),
    (0x5c525c0,0x5c52667,'0d3d2cd3f4ba11b12afff36c4b274a5495911262334e50bcadbb47ec8351189b'),
    (0x5c52670,0x5c526b7,'b54d51c25c2eb01f5a88719676bf12e591861b0384f88f603efad9fda8850c66'),
    (0x17009c0,0x1700a07,'0494e261f29d136410a8a26dca8fd8c32563e0b117b8d3d5397414492a54037a')
],0x16ffd34,{0x64e1348:0x5c525c0,0x64e1330:0x945558,0x64e0b08:0x5c54800,
             0x64df520:0x1681da0,0x64df870:0x1681dc0})
table = fraction['powers']()
assert image[0x459458:0x459460] == struct.pack('<d',-0.0)


def dest(va):
    return va+4+struct.unpack_from('<i',image,va-4096)[0]


for call, target in [(0x16ffe81,a),(0x5c524b5,b),(0x5c5264a,0x5c52670),
                     (0x5c52686,0x5c56920),(0x17009d6,0x5c56920)]:
    assert image[call-4096] == 232 and dest(call+1) == target
    print('call',hex(call),hex(target))

# Every external displacement in the two complete target bodies.
fields = {0x11e:0x451210,0x126:0x450170,0x14e:0x458ea0,0x191:0x64e1330,
          0x1cc:0x4559c0,0x1fe:0x17009c0,0x227:0x17009c0,0x253:0x64e1348,
          0x264:0x640bdc8,0x26a:0x64df870,0x271:0x640bdc8,0x277:0x64df520,
          0x27e:0x640c070,0x284:0x64df520}
other = {0x17009c0:0x5c52670,0x640bdc8:0x64c20a8,0x640c070:0x64c20d8}
for offset, target in fields.items():
    print(hex(offset),hex(dest(a+offset)),hex(dest(b+offset)))
    assert dest(a+offset) == target and dest(b+offset) == other.get(target,target)
left,right = [image[x-4096:x-4096+648] for x in (a,b)]
mask = {i+j for i in fields for j in range(4)}
diff = {i for i in range(648) if left[i]!=right[i]}
print('raw differing offsets',sorted(diff),'masked bytes',len(mask))
assert diff <= mask and 0 not in mask
assert (diff | {0}) - mask == {0}


def project(s):
    head, tail = s.lower().split(b'e',1)
    n, scale = heads[head]
    neg = tail.startswith(b'-')
    i = len(head)+1+int(neg or tail.startswith(b'+'))
    if i == len(s):
        return f'{i} peek 5'
    start = i
    while i < len(s) and 48 <= s[i] <= 57:
        i += 1
        if int(s[start:i]) >= 2**31 and n and not neg:
            return f'{i} peek 14'
    if i == start:
        return f'{i+1} peek 13'
    power = int(s[start:i])
    exp = scale+(-power if neg else power)
    v = float(n)
    if exp < -650 or not n:
        v = 0.
    elif exp > 308:
        return f'{i} peek 14'
    elif exp >= 0:
        v *= table[exp]
        if v == float('inf'):
            return f'{i} peek 14'
    else:
        while exp < -308:
            v /= table[308]
            exp += 308
        v /= table[-exp]
    return f'{i} f {fraction["bits"](-v if head.startswith(b"-") else v)}'


heads = {b'1':(1,0),b'-1':(1,0),b'0':(0,0),b'-0':(0,0),b'1.25':(125,-2),
         b'18446744073709551615.9':(2**64-1,0),b'-0.0007':(7,-4)}
cases = [b'1e214748364899]',b'1e-214748364899]',b'-0E214748364899]',
         b'1e+',b'1e+]',b'1.25E308',b'1e309',b'-1e-324',b'18446744073709551615.9e2']
cases += [h+e+bytes([i])+b']' for h in heads for e in (b'e',b'E-',b'e+',b'e2') for i in range(256)]
cases += [h+b'E'+str(i).encode()+b',' for h in heads for i in range(-350,330)]
cases += [h+b'e'+sign+str(i).encode()+b'98]' for h in heads for sign in (b'',b'+',b'-')
          for i in (214748364,214748365,2147483646,2147483647,2147483648,9999999999)]
cases += [h+b'e-'+str(2**31-1).encode() for h in heads]
expected = [project(s) for s in cases]
for rows in common['build'](here/'probe.rs',[s.hex() for s in cases]):
    for i,(want,got) in enumerate(zip(expected,rows)):
        assert got == want,(cases[i],want,got)
        if i < 9:
            print(cases[i],got)
    assert rows[0] != f'{len(cases[0])-1} peek 14'
    assert rows[2] != f'{len(cases[2])-1} f 0'
    print('rejected drain-on-error and lost negative zero')
