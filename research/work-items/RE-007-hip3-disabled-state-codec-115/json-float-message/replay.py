"""Check HIP-3 tag 3 against ELF literals, linked zmij and a decimal oracle."""
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
import runpy
import subprocess as sp

here = Path(__file__).parent
helpers = runpy.run_path(str(here.parent/'json-unit-message'/'replay.py'))
body, img, rip, data, template, digest = (helpers[k] for k in
    ('body','img','rip','data','template','digest'))
rel = img.relative_addends([0x64ec4f0,0x64e13d0])
print(rel)
f = body(rel[0x64ec4f0][1])
assert f[0x5c5511a].op_str == 'eax, 3' and f[0x5c5511d].op_str == '0x5c55148'
assert f[0x5c55148].op_str.endswith('[rdi + 8]')
assert f[0x5c5516c].op_str == '0x5c551d0'
assert rip(f[0x5c551db]) == 0x64e13d0
mask = f[0x5c55152].operands[1].imm
maximum = f[0x5c5515f].operands[1].imm
special = [data(rip(f[a]), n).decode() for a,n in
           [(0x5c5517d,3),(0x5c55184,4),(0x5c5519f,3)]]
assert f[0x5c55171].op_str == 'rcx, 0xc'
assert f[0x5c551a6].mnemonic == 'cmove'
assert body(rip(f[0x5c551f8]))[0x5c57936].op_str.endswith('[rdi + 8]')
(prefix, middle), end = template(0x44f07a, [14,11])
unit = data(0x459e48,4).decode()
(label,), end = template(rip(f[0x5c5520b]), [16])
assert data(end,3) == b'\x01`\0'
suffix = chr(img.read(end+1,1)[0])+middle+unit
fmt = body(rel[0x64e13d0][1])
decimal = fmt[0x5d0e528].operands[0].imm
assert decimal == fmt[0x5d0e6e7].operands[0].imm == 0x5d0eae0
body(decimal)
linked = (here.parents[1]/'RE-002-node115-zmij-source-link/linked-code.bin').read_bytes()
assert sha256(linked).hexdigest() == '41eab7fbae05c1b6cd8729625af204eca4421b31206614d3568f8af5c0a183a2'
fde = body.__globals__['fde']
starts = [0x5d0e0a0,0x5d0e4c0,0x5d0e880,0x5d0eae0]
assert linked != img.read(starts[0],len(linked))
print('contiguous comparison rejected, FDEs',[(hex(a),fde[a]-a) for a in starts])
assert linked == b''.join(img.read(a,fde[a]-a) for a in starts)
print('prior source-linked bodies equal',len(linked))
table = rip(fmt[0x5d0e4fd])
constants = img.read(table,17152)
print(hex(table),sha256(constants).hexdigest())
bias = fmt[0x5d0e647].disp
width = fmt[0x5d0e64c].operands[-1].imm
start = fmt[0x5d0e693].operands[-1].imm
offset = fmt[0x5d0e6ae].disp
assert (bias,width,start,offset) == (5,21,324,0x870)
assert fmt[0x5d0e64f].mnemonic == 'jae'
assert fmt[0x5d0e7be].operands[-1].imm == 0x2e30
exponents = {}
for e in range(-start,309):
    pos = offset+8*(e+start)
    row = constants[pos:pos+8]
    exponents[e] = row[:int.from_bytes(row[6:],'little')].decode()
    assert exponents[e] == f'e{e:+}'
print('exponent entries',len(exponents))


def render(bits, shift=0):
    magnitude = bits & mask
    sign = bits > mask
    if magnitude > maximum:
        return special[2 if magnitude & ((1<<52)-1) else int(sign)]
    value = unpack('<d',pack('<Q',magnitude))[0]
    # Python supplies shortest significant digits only. Reposition the
    # decimal point using the target branches and exponent records.
    from decimal import Decimal
    _, digits, power = Decimal(repr(value)).as_tuple()
    e = len(digits)+power-1
    digits = ''.join(map(str,digits)).rstrip('0') or '0'
    if not magnitude:
        s = '0.0'
    elif not 0 <= e+bias+shift < width:
        s = digits[0]+('.'+digits[1:] if len(digits)>1 else '')+exponents[e]
    elif e < 0:
        s = '0.'+'0'*(-1-e)+digits
    else:
        s = digits[:e+1].ljust(e+1,'0')+'.'+(digits[e+1:] or '0')
    return ('-' if sign else '')+s


values = {0, 1, 2, maximum, maximum+1, maximum+2, mask}
for exp in range(1,2047):
    values.update((exp<<52)+delta for delta in (-1,0,1))
for exp in range(-323,309):
    n = unpack('<Q',pack('<d',float('1e'+str(exp))))[0]
    values.update([n-1,n,n+1])
cases, answers = [], []
mutations = [0]*4
for bits in sorted(values | {n | (1<<63) for n in values}):
    cases.append(f'3 {bits}')
    s = render(bits)
    answers.append(prefix+label+s+suffix)
    for i, bad in enumerate((render(bits,1),render(bits,-1),render(bits & mask),s.replace('e+','e'))):
        mutations[i] += bad != s
for tag,n in [(1,2**64-1),(2,-1)]:
    cases.append(f'{tag} {2**64-1}')
    answers.append(prefix+f'integer `{n}'+suffix)
assert all(mutations)
print('shift thresholds +1/-1, strip sign, drop plus', mutations)
digest(cases)
digest(answers)
src = Path('src/node115-hip3-disabled-state-codec')
for p in ('Cargo.toml','Cargo.lock','src/lib.rs'):
    print(p,sha256((src/p).read_bytes()).hexdigest())
work = Path('work/hip3-float-message').resolve()
for profile in ('debug','release'):
    sp.run(['cargo','build','--quiet','--locked','--offline','--manifest-path',src/'Cargo.toml',
            '--target-dir',work]+(['--release'] if profile=='release' else []),check=True)
    path = work/profile
    assert any(constants in p.read_bytes() for p in sorted((path/'deps').glob('libzmij-*.rlib')))
    sp.run(['rustc','--edition=2021','-Copt-level='+('3' if profile=='release' else '0'),
            here/'probe.rs','--extern',f'codec={path}/libnode115_hip3_disabled_state_codec.rlib',
            '-L',f'dependency={path}/deps','-o',path/'probe'],check=True)
    got = sp.check_output([path/'probe'],input='\n'.join(cases)+'\n',text=True).splitlines()
    assert got == answers, next((c,x,y) for c,x,y in zip(cases,got,answers) if x!=y)
    print(profile,'table present, matches',len(got),'of',len(answers))
