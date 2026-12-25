"""Static reconstruction of integer formatting on the HIP-3 unit error path."""
from pathlib import Path
from struct import unpack

here = Path(__file__).parent
import runpy
helpers = runpy.run_path(str(here.parent/"json-unit-message"/"replay.py"))
body, compare, img, rip, data, template, digest = (helpers[k] for k in
    ("body","compare","img","rip","data","template","digest"))

fmt = body(0x5c4f380)
base = rip(fmt[0x5c4f387])
unsigned, signed = (base+x for x in unpack('<ii', data(base+4,8)))
assert (unsigned, signed) == (0x5c4f537, 0x5c4f49f)
assert fmt[signed+26].op_str == hex(unsigned+26)
slots = [rip(fmt[a+19]) for a in (unsigned,signed)]
rel = img.relative_addends(slots+[0x64dfa00])
print(rel)
u, s = [body(rel[k][1]) for k in slots]
assert rip(u[0x1689431]) == rip(s[0x16895ae]) == 0x46ea12
pairs = data(0x46ea12, 200).decode()
assert s[0x168959f].mnemonic == 'neg' and s[0x16895a2].mnemonic == 'cmovs'
assert s[0x1689672].mnemonic == 'setns' and u[0x1689516].op_str == 'esi, 1'
assert rip(u[0x168951d]) == rip(s[0x168968e]) == 0x64dfa00
pad = body(rel[0x64dfa00][1])
assert pad[0x167ea0a].op_str == 'esi, esi' and pad[0x167ea12].mnemonic == 'cmovne'
minus = chr(pad[0x167ea0c].operands[1].imm)
(prefix, middle), end = template(0x44f07a, [14,11])
assert data(end,1) == b'\0'
unit = data(0x459e48,4).decode()
(integer,), end = template(rip(fmt[0x5c4f55d]), [9])
assert data(end,3) == b'\x01`\0'
closing = chr(img.read(end+1,1)[0])


def constant(a,b):
    n = u[a].operands[-1].imm
    assert n == s[b].operands[-1].imm
    return n


threshold = constant(0x168943b,0x16895b5)
mul = constant(0x1689444,0x16895c2)
shift = constant(0x1689469,0x16895d9)
radix = constant(0x168946d,0x16895dd)
small = constant(0x1689479,0x16895e9)
short = constant(0x1689480,0x16895f0)


def pair(n):
    assert 0 <= n < 100
    return pairs[2*n:2*n+2]


def digits(n):
    out = ''
    while n >= threshold:
        high = n*mul >> (64+shift)
        low = n-high*radix
        a = low*small >> short
        out = pair(a)+pair(low-100*a)+out
        n = high
    if n > 9:
        high = ((n >> 2)*small) >> 17
        out = pair(n-100*high)+out
        n = high
    if n or not out:
        out = pair(n)[1]+out
    return out


def row(key, token, mutation=''):
    head = '{"'+key+'": '
    n = len(head)+len(token)
    if token in ('01','-01'):
        return f'{n-1} error 13'
    if token in ('-0','1.0','1e0','18446744073709551616','-9223372036854775809'):
        return f'{n} float'
    value = int(token)
    if mutation == 'unsigned':
        value %= 2**64
    if mutation == 'signed' and value >= 2**63:
        value -= 2**64
    raw = digits(abs(value))
    assert raw == str(abs(value))
    if mutation == 'drop_zero':
        raw = raw.lstrip('0')
    if mutation == 'table':
        raw = raw.replace('9','8')
    sign = minus if value < 0 else ''
    return f'{n} {prefix}{integer}{sign}{raw}{closing}{middle}{unit}'


numbers = set(range(110))
for b in (2,10):
    for i in range(1,65 if b==2 else 21):
        numbers.update(b**i+j for j in (-1,0,1))
tokens = [str(sign*n) for n in sorted(numbers) for sign in (1,-1)
          if (sign>0 and n<2**64) or (sign<0 and 0<n<=2**63)]
tokens += ['01','-01','-0','1.0','1e0','18446744073709551616','-9223372036854775809']
cases = [(k,t) for k in ('Na','m','UserDisabled','ValidatorDisabled') for t in tokens]
inputs = ['{"'+k+'": '+t+'}' for k,t in cases]
answers = [row(*case) for case in cases]
for mutation in ('unsigned','signed','drop_zero','table'):
    count = sum(row(*case, mutation)!=out for case,out in zip(cases,answers))
    assert count
    print('mutation',mutation,count)
digest(inputs)
digest(answers)
compare(inputs,answers,here/'probe.rs','mdintegermessage')
