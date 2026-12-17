"""Compose the signed proposal with its real category writer in the static model."""
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, 'tools')
import re015_signed_action_rmp_115 as r

BODY, CATEGORY = 0x2407d40, 0x245a590
image = r.Image(Path('artifacts/node/115/hl-node').read_bytes())
bounds = r.fde_rows(image, [BODY, CATEGORY, r.sa_HU64, r.sa_WS, r.sa_UINT, r.sa_CHAIN])
ext = dict(bounds.values())
assert ext[BODY] == 0x240811d
machine = r.sa_machine(image, ext)
print('RE-005 #115', r.SHA256, 'python3', sys.argv[0])
for start, end in ext.items():
    print(hex(start), hex(end), hashlib.sha256(image.code(start, end-start)).hexdigest())


def proposal(mode, tag, k, nonce):
    title = b'T' * [0, 1, 31, 32, 255, 256][k % 6]
    desc = b'D' * [32, 31, 1, 0, 256, 255][k % 6]
    strings = b'typegovPropose' + title + desc
    st = bytearray(r.sa_ST_SIZE)
    for off, pos, val in [(0, 14, title), (24, 14+len(title), desc)]:
        r.put(st, off, 8, len(val))
        r.put(st, off+8, 8, r.STR_AT+pos)
        r.put(st, off+16, 8, len(val))
    st[48:80] = bytes(range(k, k+32)) if k else bytes(32)
    r.put(st, 80, 8, nonce)
    st[88:90] = bytes([(tag+k) % 4, tag])
    return dict(body=BODY, k=k, st=bytes(st), strs=strings.ljust(r.STR_SIZE, b'\0'),
                tag=b'type', variant=b'govPropose', tag_at=0, variant_at=4,
                map=mode, prefix=b'XYZ', room=0, ser_tail=bytes(8), fault=None,
                real=(CATEGORY,)), len(title), len(desc)


def check(c, want, model=machine):
    got = r.sa_run_case(model, c)
    problem = r.sa_compare(c, want, got)
    assert not problem, problem
    return got


nonces = [0, 127, 128, 255, 256, 65535, 65536, 2**32-1, 2**32, 2**64-1]
names = (b'accelerated', b'constitutional', b'ecosystem', b'electoral')
faults = 0
for mode in (0, 1):
    for tag, name in enumerate(names):
        for k, nonce in enumerate(nonces):
            c, nt, nd = proposal(mode, tag, k, nonce)
            old = dict(c, real=())
            base = r.sa_model(old)
            _, at, arg = base[2][0]
            assert arg == tag and base[3][-2:] == [CATEGORY, r.sa_HU64]
            field = (r.mp_str(b'category') if mode else b'') + r.mp_str(name)
            wire = base[0][:at] + field + base[0][at:]
            want = wire, None, [], base[3]
            got = check(c, want)
            assert check(dict(c, room=2048), want)['reserves'] == []
            print('wire', mode, tag, k, nt, nd, nonce, got['out'][3:].hex(), sep='\t')
            if k == 0 and tag == 0:
                before = check(old, base)
                print('stub/real lengths', len(before['out']), len(got['out']),
                      'calls', [hex(x) for x in got['calls']])
            for i, target in enumerate(base[3]):
                prefix, error, _, calls = r.sa_model(dict(old, fault=i))
                if target == r.sa_HU64:
                    prefix = prefix[:at] + field + prefix[at:]
                bad = check(dict(c, fault=i), (prefix, error, [], calls))
                faults += 1
                if k == 0 and tag == 0:
                    print('fault', mode, i, hex(target), bad['out'].hex(), bad['result'].hex())
print('fault cases', faults)
for site in [0x2407f8b, 0x2407f9b, 0x2407fa0, 0x2407fbc]:
    corrupt = r.sa_machine(image, ext, {site: image.code(site, 1)[0] ^ 1})
    delta = r.sa_compare(c, want, r.sa_run_case(corrupt, c))
    assert delta
    print('detected bit flip', hex(site), delta)
