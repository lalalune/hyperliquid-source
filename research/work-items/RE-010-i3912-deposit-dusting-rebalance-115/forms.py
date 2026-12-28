"""Exercise #115's MessagePack body selector and both writers for the three payloads."""
from pathlib import Path
import itertools
import runpy
import sys
from collections import Counter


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
forms = runpy.run_path(str(HERE.parent / 'RE-010-i3912-spot-profile-keys-115/forms.py'))
W, X, encode, text, spellings = (forms[k] for k in ('W', 'X', 'encode', 'text', 'spellings'))
SHA = forms['cv']['SHA']
FIVE = dict(token=2, technicalStaker='0x'+'11'*20, treasuryStaker='0x'+'22'*20,
            treasuryEvmAddress='0x'+'33'*20, evmRebalanceContract='0x'+'44'*20)


def actions():
    integers = [b'\0', b'\x7f', b'\xff', b'\xc0', b'\xc2', b'\xc3', b'\x90', b'\xa0']
    for i in range(8):
        marker, width = bytes([0xcc+i]), 1 << (i % 4)
        integers.extend((marker + n.to_bytes(width, 'big')) for n in (0, 1, (1 << (8*width))-1))
    wei = encode(dict(type='cDeposit2', wei=1))
    dust = encode(dict(type='spotUser', toggleSpotDusting=dict(optOut=True)))
    vote = encode(dict(type='validatorL1Vote', E=FIVE))
    for tag, base, keys in (('deposit', wei, [(0, 'wei')]),
                            ('dust', dust, [(0, 'toggleSpotDusting'), (0, 'optOut')]),
                            ('vote', vote, [(6, 'E'), *enumerate(FIVE)])):
        for index, name in keys:
            for key in spellings(index, name):
                yield tag, base.replace(text(name), key, 1)
    for number in integers:
        yield 'deposit', wei[:-1] + number
        yield 'deposit', b'\x92' + text('cDeposit2') + number
        yield 'vote', vote.replace(text('token') + b'\2', text('token') + number)
        yield 'dust', dust[:-1] + number
    for tag, body in (('deposit', wei), ('dust', dust)):
        prefix = text('type') + text('cDeposit2' if tag == 'deposit' else 'spotUser')
        yield tag, b'\x81' + prefix
        yield tag, b'\x83' + body[1:] + body[1+len(prefix):]
    d = dust[:-len(encode(dict(optOut=True)))]
    for child in ([], {}, [True], [False], [None], [False, True], dict(optOut=False)):
        yield 'dust', d + encode(child)
    prefix = vote[:-len(encode(FIVE))]
    for order in itertools.permutations(FIVE):
        yield 'vote', prefix + encode({k: FIVE[k] for k in order})
    for i, key in enumerate(FIVE):
        missing = {k: v for k, v in FIVE.items() if k != key}
        yield 'vote', prefix + encode(missing)
        yield 'vote', prefix + b'\x85' + encode(missing)[1:] + text(next(iter(missing))) + b'\0'
        yield 'vote', prefix + encode(list(missing.values()))
        if i:
            for address in (b'\x77'*19, b'\x77'*20, b'\x77'*21, '77'*20, '0x'+'AA'*20, None):
                yield 'vote', prefix + encode({**FIVE, key: address})
    yield 'vote', prefix + encode(list(FIVE.values()))


def main():
    check_manifest()
    im = X.load_image(expected=SHA)
    print(SHA)
    counts = Counter()
    lines = ['input\ttag\twritten\tnamed']
    for name, data in dict.fromkeys(actions()):
        tag, raw, named = W.run(im, data)
        W.need(tag in (0xc0, 0x1a2), 'body status')
        counts[name, hex(tag)] += 1
        lines.append('\t'.join((data.hex(), hex(tag), raw.hex() or '-', named.hex() or '-')))
    data = '\n'.join(lines)+'\n'
    path = HERE / 'forms.tsv'
    if sys.argv[1:] == ['--write']:
        path.write_text(data)
    W.need(path.read_text() == data, 'changed forms')
    print(len(lines)-1, sorted(counts.items()))


if __name__ == '__main__':
    main()
