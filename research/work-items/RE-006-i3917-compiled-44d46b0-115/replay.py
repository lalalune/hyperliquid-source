# SPDX-License-Identifier: MIT
"""RE-006 #3917. Read-only static comparison of selected node 115 ELF VAs."""
import json
import sys
from hashlib import sha256
from mmap import mmap, ACCESS_READ
from pathlib import Path
from struct import iter_unpack, unpack_from, pack
import capstone
from elftools.elf.elffile import ELFFile

root = Path(sys.argv[1])
here = Path(__file__).resolve().parent
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
target = (root/'artifacts/node/115/hl-node').open('rb')
b = mmap(target.fileno(), 0, access=ACCESS_READ)
elf = ELFFile(target)


def check(ok, context):
    if not ok:
        raise ValueError(context)


check(sha256(b).hexdigest() == digest, 'wrong node')
header = f'RE-006 #3917 node115 {digest}\n'
text = elf.get_section_by_name('.text')
hdr = elf.get_section_by_name('.eh_frame_hdr')
rela = elf.get_section_by_name('.rela.dyn')
dyn = elf.get_section_by_name('.dynsym')
check(text['sh_addr']-text['sh_offset'] == 4096, 'text bias')
check(hdr['sh_addr'] == hdr['sh_offset'] == 0xb9ea40, 'eh bias')


def body(a):
    h = hdr['sh_addr']
    check(b[h:h+4] == bytes.fromhex('011b033b'), 'header encoding')
    left, right = 0, unpack_from('<I', b, h+8)[0]
    while left < right:
        k = (left+right)//2
        start, delta = unpack_from('<ii', b, h+12+8*k)
        if h+start < a:
            left = k+1
        elif h+start > a:
            right = k
        else:
            f = h+delta
            size, back, pc, n = unpack_from('<IIiI', b, f)
            c = f+4-back
            cie = b[c+4:c+25]
            plain = cie.startswith(bytes.fromhex('00000000017a5200017810011b'))
            personality = (cie.startswith(bytes.fromhex('00000000017a504c5200017810079b'))
                           and cie[19:] == b'\x1b\x1b')
            check(plain or personality, (hex(a),cie.hex()))
            check(size >= 12 and f+8+pc == a and 0 < n < 20000, hex(a))
            return b[a-4096:a-4096+n]
    raise ValueError(hex(a))


def baseline():
    row, = json.loads((root/'research/byte-windows/foundation-pretty-un-row.json').read_text(encoding="utf-8"))['windows']
    ref = body(0x44d46b0)
    check(len(ref) == 770 and sha256(ref).hexdigest() == row['target_body_sha256'], 'target body')
    prior = row['prior_candidate']
    rel = json.loads((root/prior['relocations']['path']).read_text(encoding="utf-8"))['records'][0]['relocations']
    fields = {i for r in rel for i in range(r['offset'], r['offset']+r['width'])}
    check(len(rel) == 20 and len(fields) == 80, 'fields')
    yield f'44d46b0 {sha256(ref).hexdigest()} fields={len(rel)}'
    for record, expected in [(prior, 696), (row, 770)]:
        s = record['source']
        src = (root/s['path']).read_bytes()[s['offset']:][:s['length']]
        check(sha256(src).hexdigest() == s['body_sha256'], 'source')
        diff = [i for i,(x,y) in enumerate(zip(src,ref,strict=True)) if x != y]
        check(770-len(diff) == expected and set(diff) <= fields, 'comparison')
        yield f"{s['path']} {s['body_sha256']} raw={expected}/770 fixed=690/690 unequal={diff}"


# Function start followed by selected instruction starts, all in ELF VA.
sites = """
3c2f460 3c2f479 3c2f711 3c2f718 3c2f71b
3d2dcb0 3d2dcbe 3d2dcc4 3d2dccb 3d2dcd0 3d2dd04 3d2dd0a
44d27a0 44d27b9 44d291a 44d2924 44d2932 44d293c 44d294a 44d2954
44f4a00 44f4a14 44f4a1b 44f4a5a
3684520 36845df
4648ac0 4648bc8
4626710 4626a10 4626a1d
44f4830 44f4844 44f484b 44f488a
3685c00 3685cbf
4642360 4642468
461ad50 461b050 461b05d
44f4d80 44f4d85 44f4d88 44f4d8f 44f4d94
4648fa0 46490b4
46250e0 46253e0 46253ed
44d46b0 44d46cc 44d4704 44d470e 44d4713 44d4722 44d476b 44d4770 44d4778 44d478b 44d4795 44d479a 44d47dc 44d47df 44d4998 44d49a5
43cdf40 43cdf4e 43cdf54 43cdf5b 43cdf66 43cdf80 43cdf83 43cdf93
40b5b20 40b69e0 40b69eb 40b69f0 40b69f8 40b6a00 40b6a03 40b6a09 40b6a11 40b6a15 40b6a1d 40b6a21 40b6a29 40b6a31 40b6f17 40b76e2 40b76ea 40b76f0 40b76fc 40b7bed 40b7bf5 40b7bfd 40b7c02 40b84aa 40b84b2 40b84ba 40b84c2 40b85bb 40b85c0 40b85c6
3c96400 3c964f1
379f540 379f5e1
3f50380 3f504a7 3f504ac 3f504b1 3f504b6 3f504bb 3f50506
40002b0 40002c4 4000328 40004f9 4000501 4000605 400060d 4000611 4000617 400061b 400061d 4000621 4000627 400062b 400062d 4000630 4000632 4000634 4000636 4000638 400063a 4000640 4000650 4000657 400065d 40006c0 40006c3 40006c8 40006ca 40006cf 40006d2 40006d4 40007bc 40007c2 4000821 4000837 400083c 400083e 4000844 400084c 4000851 4000926 4000934 4000939 40009d2 4000a9b 4000aa7 4000afa 4000b1c 4000b28
44dcc90 44dcc9b 44dcca2 44dcca7
3ef2dc0 3ef2e8d 3ef2e9d 3ef2ea2 3ef2ea5 3ef2ea7 3ef2eaa 3ef2eac 3ef2eaf 3ef2eb1 3ef2ec9 3ef2eda 3ef2eee 3ef2efd 3ef2f1f 3ef2f30
38db960 38db96b 38db972 38db977
2c02dd0 2c02e00 2c02e03 2c02e38
44d7b10 44d7b59 44d7daa 44d7def 44d7df5 44d7e05 44d7e0c 44d7e11 44d7e16 44d7e1b 44d7e23 44d7e2b 44d7e33 44d7e3b 44d7e47 44d7e54 44d7e73 44d7e78 44d7e7e 44d7e83 44d7e88 44d7e97 44d7ea1 44d7ea4 44d7ec1 44d7ecd 44d7ed5 44d7edd
"""
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoded = {}
raw = {}
for line in sites.strip().splitlines():
    start, *wanted = (int(s, 16) for s in line.split())
    code = body(start)
    ii = list(md.disasm_lite(code, start))
    check(sum(i[1] for i in ii) == len(code), hex(start))
    raw[start] = code
    for a,n,m,o in ii:
        if a in wanted:
            decoded[a] = code[a-start:a-start+n]
    check(set(wanted) <= decoded.keys(), set(wanted)-decoded.keys())

slots = {x:(t,z) for x,t,z in iter_unpack('<QQq',rela.data())
         if x in (0x647b430,0x647b4c0,0x647fbd8,0x646b108,0x647b228,
                  0x648cff8,0x648cfe0,0x64e7a68,0x648c3d0,0x648c3e8,0x64df508)}
check(len(slots) == 11, 'missing relocation')
lengths = {0x3d2dcc4:7,0x44f4a14:21,0x44f4844:26,0x44f4d88:27,
           0x44d4704:1,0x44d478b:1,0x40b76f0:27,0x4000a9b:1,
           0x4000b1c:1,0x44dcc9b:19,0x38db96b:3}


def observe(edits):
    result = {}
    for a,src in decoded.items():
        code = edits.get(a,src)
        (_,n,m,o), = md.disasm_lite(code,a)
        s = f'{m} {o}'
        if 'rip' in o:
            dest = a+n+unpack_from('<i',code,n-4)[0]
            s += f' -> {dest:x}'
            if a in lengths:
                s += ' '+repr(b[dest:dest+lengths[a]])
        result[a] = s
    for x,(t,z) in sorted(slots.items()):
        if t == 8:
            z = edits.get(x,z)
            s = f'RELATIVE {z:x}'
            if z < 0x1419300:
                off, = elf.address_offsets(x)
                n,line,col = unpack_from('<QII',b,off+8)
                val = b[z:z+n]
                if x not in (0x647b430,0x647b4c0):
                    val = val.split(b'z_vendor/')[-1]
                    s += f' {line}:{col}'
                s += ' '+repr(val)
        else:
            check(t & 0xffffffff == 6, 'GLOB_DAT')
            s = 'GLOB_DAT '+dyn.get_symbol(t>>32).name
        result[x] = s
    return result


def validate(obs):
    expected = {
        0x647b228: 'RELATIVE 38db960',
        0x646b108: 'RELATIVE 38db960',
        0x38db96b: "94518c b'u64'",
        0x648c3d0: "177:40 b'l1/src/bridge2.rs'",
        0x648c3e8: "178:45 b'l1/src/bridge2.rs'",
        0x44d47df: 'call 0x43cdf40',
        0x40006cf: 'xor ecx, 0x65',
        0x40b84c2: 'movups xmmword ptr [rsp + 0x5c8], xmm0',
        0x44d47dc: 'mov rsi, qword ptr [rbx]',
        0x4000837: 'call 0x3ef2dc0',
        0x40b7bf5: 'lea rsi, [rsp + 0x428]',
        0x44d294a: 'lea rsi, [rbx + 0x1a0]',
        0x64df508: 'GLOB_DAT memcpy',
    }
    return [a for a,v in expected.items() if not obs[a].endswith(v)]


def trace():
    ref = observe({})
    check(not validate(ref), validate(ref))
    for a,code in raw.items():
        yield f'FDE {a:x}..{a+len(code):x} {sha256(code).hexdigest()}'
        for pc,src in decoded.items():
            if a <= pc < a+len(code):
                yield f'{pc:x} {src.hex()} {ref[pc]}'
    for x in sorted(slots):
        yield f'{x:x} {ref[x]}'
    # Substitute actual peer addresses, or change one decoded offset/alias.
    for a,v in [(0x647b228,0x44dcc90),(0x648c3d0,0x43e34c),
                (0x44d47df,decoded[0x44d47df][:1]+pack('<i',0x3ef2dc0-0x44d47e4)),
                (0x40006cf,decoded[0x40006cf][:-1]+b'f'),
                (0x40b84c2,decoded[0x40b84c2][:-4]+pack('<i',0x5d0)),
                (0x44d47dc,decoded[0x44d47dc][:-1]+bytes([0x31]))]:
        changed = observe({a:v})
        check(validate(changed) == [a], hex(a))
        yield f'rejected {a:x} {changed[a]}'


for name,lines in [('baseline',baseline()),('offline',trace())]:
    output = header+'\n'.join(lines)+'\n'
    if sys.argv[2:] == ['--print',name]:
        print(output,end='')
    elif len(sys.argv)==2:
        check((here/(name+'.log')).read_bytes()==output.encode(),name)
if len(sys.argv)==2:
    print(f'PASS {len(raw)} FDEs, {len(decoded)} instructions, {len(slots)} relocations, six controls, both logs')
elif sys.argv[2:] not in (['--print','baseline'],['--print','offline']):
    raise SystemExit('replay.py ROOT [--print baseline|offline]')
