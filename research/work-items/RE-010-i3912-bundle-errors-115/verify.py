"""RE-010 #3912. Error precedence from the signed bundle through action-body selection."""
from pathlib import Path
import runpy
import sys


MANIFEST_EXTERNAL = frozenset(set())


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

BASE = Path(__file__).resolve().parents[1]
f = runpy.run_path(str(BASE/'RE-010-i3912-validator-signer-selectors-115/forms.py'))
W, X, SHA = (f[t] for t in ('W','X','SHA'))
SRC, OUT = W.V.SRC, W.V.OUT
BUNDLE, RECORD, HEADER = 0x36abb10, 0x38d8420, 0x32679a0
NOOP = b'\x00\x81\xa4type\xa4noop'
SUFFIX = bytes(range(64))+b'\x1b'
NONCE = bytes(range(8))


def test(image,data,valid=True):
    trace = []
    m, _ = W.BASE.machine(image)
    mem = m.memory
    for slot, fake, hook in ((W.V.BCMP, 0xfeed1000, W.V.bcmp), (W.MEMCMP, 0xfeed1008, W.memcmp)):
        mem.statics[slot] = fake
        m.slots[fake] = m.calls[fake] = hook
    mem.statics[W.CPU] = 1
    def absorb(cpu):
        W.need((cpu.regs[X.RSI],cpu.regs[X.RDX])==(SRC,len(data)-65),'prefix')
    def digest(cpu):
        W.need(cpu.regs[X.RDX]==32,'digest')
        mem.put_bytes(cpu.regs[X.RSI],bytes(32))
    def recover(cpu):
        trace.append('recover')
        addr=cpu.regs[X.RDI]
        mem.put_bytes(addr,(b'\0'+b'\x33'*20) if valid else (b'\1'+bytes(7)+bytes([3])*8))
    # Omit the hash and curve calculations. Only the length of the covered
    # message and the outer branches on the recovery result are in scope.
    hooks={0x5cda910:absorb,0x5cdad40:digest,0x1536a90:recover}
    m.real=m.real-set(hooks)
    for a,hook in hooks.items():
        m.slots[a]=m.calls[a]=hook
    m.seen=set()
    mem.put_bytes(SRC,data)
    m.run(BUNDLE,{X.RDI:OUT,X.RSI:SRC,X.RDX:len(data)})
    tag = mem.read(OUT,2)
    detail = mem.read(OUT+2,1) if tag in (0x8d,0x8e,0x8f,0xb2) else -1
    path = [int(bool(trace)), *(int(k in m.seen) for k in (HEADER, RECORD, W.V.SELECT))]
    W.need(path == sorted(path,reverse=True), 'phase order')
    W.need(bool(trace) == (len(data)>=135), 'minimum before recovery')
    W.need(valid or tag == (0x7e if trace else 0x8a), 'recovery before header')
    rows = []
    if tag == 0x1a2:
        W.need(mem.bytes_at(OUT+40,20) == b'\x33'*20, 'broadcaster')
        W.need(mem.read(OUT+32,8) == int.from_bytes(NONCE,'big'), 'nonce')
        for i in range(mem.read(OUT+24,8)):
            a = mem.read(OUT+16,8) + 360*i
            opt = lambda off, n: mem.read(a+off,n)
            vault = mem.bytes_at(a+337,20).hex() if opt(336,1) else '-'
            expiry = str(opt(8,8)) if opt(0,8) else '-'
            W.need(mem.bytes_at(a+256,65)==SUFFIX[:32][::-1]+SUFFIX[32:64][::-1]+SUFFIX[-1:], 'signature')
            named = W.named(m, a+16)
            rows.append('/'.join(map(str,(opt(328,8),vault,opt(357,1),expiry,named.hex()))))
    return hex(tag),detail,sum(path),','.join(rows) or '-'


def pack(h,p):
    return len(h).to_bytes(4,'big')+h+p+NONCE+SUFFIX


def bundle(*rows):
    return pack(bytes([0x90+len(rows), *map(len,rows)]), b''.join(rows))


def cases():
    short = bytes(134)
    yield 'minimum', short
    yield 'minimum-pass', bytes(135)
    yield 'bad-offset', b'\xff'*4+bytes(58)+NONCE+SUFFIX
    yield 'empty-header', pack(b'',bytes(58))
    yield 'bad-header', pack(b'\xc1',bytes(57))
    yield 'negative-length', pack(b'\x91\xff',bytes(56))
    yield 'empty-padded',pack(b'\x90'+bytes(57),b'')
    yield 'empty-unclaimed',pack(b'\x90',bytes(57))
    yield 'sum-overflow',pack(b'\x92\xcf'+b'\xff'*8+b'\1',bytes(47))
    for n in (49_999_999,50_000_000,50_000_001):
        yield 'sum-'+str(n),pack(b'\x91\xce'+n.to_bytes(4,'big'),bytes(52))
    prefix = SUFFIX+NONCE
    plain = prefix+bytes(3)+NOOP
    vault = b'\x01'+bytes(range(20))
    expiry = b'\1'+(1234567).to_bytes(8,'big')
    full = prefix+vault+b'\1'+expiry+NOOP
    for n in range(56,len(full)+1):
        yield 'cut-'+str(n),bundle(full[:n])
    for field in range(3):
        for value in (2,3,127,128,254,255):
            flags = bytes(field)+bytes([value])*(3-field)
            yield 'flag-%d-%d'%(field,value),bundle(prefix+flags+b'\xff')
    for i,body in enumerate((b'',b'\x03',b'\xff',b'\0',b'\1',b'\2',NOOP,NOOP+b'\x01')):
        yield 'body-'+str(i),bundle(prefix+bytes(3)+body)
    # Exercise the key normalization paths through full signed rows.
    modify = prefix+bytes(3)+b'\x00\x81\xa4type\xadevmUserModify'
    deposit = prefix+bytes(3)+b'\x00\x82\xa4type\xa9cDeposit2\0\xd1\0\x10'
    dust = prefix+bytes(3)+b'\x00\x82\xa4type\xa8spotUser\0\x81\0\xc3'
    vote = prefix+bytes(3)+b'\x00\x82\xa4type\xb0VoteGlobalAction\xa2ee\xc2'
    yield 'normalized',bundle(modify,deposit,dust,vote)
    yield 'cancel-after-map',bundle(modify,dust[:-1]+b'\xc0',deposit)
    yield 'cut-after-map',bundle(deposit,vote[:-1])
    yield 'invalid-flag-after-vote',bundle(vote,prefix+b'\xff\xff\xff')
    yield 'two',bundle(plain,full)
    yield 'first-fails',bundle(prefix+b'\2\3\4',full)
    yield 'second-fails',bundle(plain,prefix+b'\0\0\x7f',full)
    yield 'second-empty',bundle(plain,b'')
    yield 'length-before-flag',pack(b'\x91\x4d',prefix+b'\2\3\4')


def main():
    check_manifest()
    from collections import Counter
    im=X.load_image(expected=SHA)
    print(SHA)
    lines = ['case\trecover\tinput\ttag\tdetail\tphase\trows']
    counts=Counter()
    for name, data in cases():
        for valid in (True,False) if name in ('minimum','minimum-pass','bad-offset','two','first-fails') else (True,):
            result=test(im,data,valid)
            counts[result[0]] += 1
            lines.append('\t'.join(map(str,(name,int(valid),data.hex(),*result))))
    text='\n'.join(lines)+'\n'
    path=Path(__file__).with_name('cases.tsv')
    if sys.argv[1:] == ['--write']:
        path.write_text(text)
    W.need(text == path.read_text(), 'changed bundle results')
    print(len(lines)-1,sorted(counts.items()))


if __name__=='__main__':
    main()
