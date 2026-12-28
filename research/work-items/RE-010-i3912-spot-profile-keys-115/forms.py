"""RE-010 #3912. Buffered keys and profile defaults through the two #115 writers."""
from pathlib import Path
import runpy
import sys
from unittest.mock import patch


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

HERE = Path(__file__).resolve().parent
cv = runpy.run_path(str(HERE.parent / 'RE-010-i3912-validator-signer-selectors-115/forms.py'))
W, X, text, spellings = (cv[k] for k in ('W', 'X', 'text', 'spellings'))


def encode(v):
    """Synthetic inputs here use small containers, ASCII and positive fixints."""
    if v is None:
        return b'\xc0'
    if type(v) is bool:
        return bytes([194 + v])
    if type(v) is int:
        return bytes([v])
    if type(v) is str:
        return text(v) if len(v) < 32 else bytes([0xd9, len(v)]) + v.encode()
    if type(v) is bytes:
        return b'\xc4' + bytes([len(v)]) + v
    if type(v) is list:
        return bytes([0x90 + len(v)]) + b''.join(map(encode, v))
    return bytes([0x80 + len(v)]) + b''.join(text(k) + encode(a) for k, a in v.items())


spec = dict(name='Q', szDecimals=1, weiDecimals=2)
address = '0x' + '01'*20
spot = dict(
    registerToken=spec,
    registerToken2=dict(spec=spec, maxGas=3, fullName='r'),
    userGenesis=dict(token=1, userAndWei=[], existingTokenAndWei=[], blacklistUsers=[]),
    genesis=dict(token=1, maxSupply='3', noHyperliquidity=True),
    registerSpot=dict(tokens=[1, 2]),
    registerHyperliquidity=dict(spot=1, startPx='1', orderSz='2', nOrders=3, nSeededLevels=4),
    requestEvmContract=dict(token=1, address=address, evmExtraWeiDecimals=1),
    setFullName=dict(token=1, fullName='t'),
    setTokenAnnotation=dict(token=1, annotation=dict(category='a', description='b', displayName='c', keywords=['d'])),
    setDeployerTradingFeeShare=dict(token=1, share='3'),
    setDeployerLabel=dict(label='a'),
    enableFreezePrivilege=dict(token=1),
    freezeUser=dict(token=1, user=address, freeze=True),
    revokeFreezePrivilege=dict(token=1),
    enableQuoteToken=dict(token=1),
    disableQuoteToken=dict(token=1),
)
profile = dict(node_ip=dict(Ip='192.0.2.1'), name='t', description='d', unjailed=True,
               disable_delegations=False, commission_bps=1, signer=address)


def keys(i, name, count):
    # The shared probe uses 3 as the first invalid index. Replace those
    # controls with the boundary of this table and keep ordinal 3 valid.
    for k in spellings(i, name):
        if k not in (b'\x03', b'\xcc\x03'):
            yield k
    if i == 3:
        yield bytes([i])
        yield bytes([0xcc, i])
    yield bytes([count])
    yield bytes([0xcc, count])


def main():
    check_manifest()
    im = X.load_image(expected=cv['SHA'])
    print(cv['SHA'], flush=True)
    make = W.BASE.machine
    seen = set()
    results = {}

    def trace(*args):
        m, h = make(*args)
        m.seen = seen
        return m, h

    def run(body):
        if body not in results:
            seen.clear()
            tag, raw, named = W.run(im, body)
            W.need(tag in (0xc0, 0x1a2), 'unknown status')
            results[body] = tag, raw, named, seen.intersection((0x3b516c0, 0x3b099e0, 0x4467760))
        return results[body]

    with patch.object(W.BASE, 'machine', trace):
        prefix = b'\x82\xa4type'+text('spotDeploy')
        for i, (name, v) in enumerate(spot.items()):
            start = prefix + text(name)
            tag, raw, named, _ = run(start + encode(v))
            W.need(tag == 0x1a2 and raw.startswith(b'\0'+start) and named == start+encode(v), name)
            for k in keys(i, name, len(spot)):
                for payload in (named[len(start):], raw[1+len(start):]):
                    status, body, form, sites = run(prefix+k+payload)
                    if status == tag:
                        W.need((body, form) == (raw, named), 'spot variant')
                        W.need((0x3b516c0 in sites) == (0xc4 <= k[0] <= 0xc6), 'spot bytes')
            print(name, len(results), flush=True)
        prefix = b'\x82\xa4type'+text('CValidatorAction')
        start = prefix + text('changeProfile')
        for i, (name, v) in enumerate(profile.items()):
            packed = encode(v)
            tag, raw, named, _ = run(start + encode({name:v}))
            W.need(tag == 0x1a2, name)
            for k in keys(i, name, len(profile)):
                status, body, form, sites = run(start+b'\x81'+k+packed)
                if status == tag:
                    W.need((body, form) == (raw, named), 'field value')
                    W.need(0x3b099e0 in sites and (0x4467760 in sites)==(0xc4 <= k[0] <= 0xc6), 'profile bytes')
                run(start+b'\x82'+text(name)+packed+k+packed)
            run(start+encode({name:None}))
            print(name, len(results), flush=True)
        for mask in range(128):
            pairs = [(n, v) for i, (n, v) in enumerate(profile.items()) if mask & 1<<i]
            payload = encode(dict(reversed(pairs)))
            status, raw, named, sites = run(start+payload)
            W.need(status == 0x1a2 and 0x3b099e0 in sites, 'profile subset')
            W.need(run(prefix+b'\x01'+payload)[:3]==(status, raw, named), 'profile index')
        for v in [[], [None]*6, [None]*7, [None]*8, list(profile.values()), {'other':1},
                  dict(signer=bytes(20)), dict(unjailed=1), dict(node_ip='192.0.2.1')]:
            run(start+encode(v))
    lines = ['input\ttag\twritten\tnamed']
    for data, (tag, raw, named, _) in results.items():
        lines.append('\t'.join([data.hex(), hex(tag), raw.hex() or '-', named.hex() or '-']))
    print('inputs', len(results), 'accepted', sum(v[0]==0x1a2 for v in results.values()))
    blob = ('\n'.join(lines)+'\n').encode()
    path = HERE / 'forms.tsv'
    if sys.argv[1:] == ['--write']:
        path.write_bytes(blob)
    W.need(path.read_bytes() == blob, 'native forms')


if __name__ == '__main__':
    main()
