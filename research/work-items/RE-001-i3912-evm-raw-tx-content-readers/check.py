#!/usr/bin/env python3
"""Compare, register and recheck the two buffered-content readers of EvmRawTxAction of node #115.

check.py --build OUT [--write]   compare the objects build.sh left in OUT; with --write, store them
check.py [--register]            recheck the stored bodies, frames and callees (and write the registry shard)
Selection, relocation referents, corruption controls and registration are those of RE-008-fam-a-order-decoders.
"""
import argparse, collections, hashlib, importlib.util, json, re, runpy
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('fam_a_census', ROOT / 'research/work-items/RE-008-fam-a-order-decoders/census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE = HERE
census.SHARD = 'research/byte-windows/aw-evm-raw-tx-content.json'
census.CRATES = ('*',)
base = census.base
base.objects = lambda d, _: [p for p in sorted(Path(d).glob('*.rcgu.o')) if p.read_bytes()[:4] == b'\x7fELF']
peer = runpy.run_path(str(ROOT / 'research/work-items/RE-005-i3912-json-action-readers/check.py'))
U, OBJ, frames = (peer[k] for k in ('U', 'OBJ', 'frames'))
EXPECTED_README_MD_EXACT = ['# RE-001 / #3912: the two buffered-content readers of `EvmRawTxAction`, `0x3a14ee0` and `0x399b640`', '- Component ID: `action-wire`', '- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`', '- Claim status: observation (bodies, frames, referents); inference (Rust names)', '- Scope: two instances of `ContentDeserializer<E>::deserialize_struct` for the serde-derived `EvmRawTxAction { data }`. No progress gate.', '## Result', '| Function | Error type | Size | Raw-equal | Relocated fields |', '| --- | --- | ---: | ---: | ---: |', '| `0x3a14ee0..0x3a15a5d` | `rmp_serde::decode::Error` | 2,941 | 2,692 | 68 |', '| `0x399b640..0x399bf06` | `serde_json::Error` | 2,246 | 2,025 | 62 |', '', 'Every byte outside the relocated fields is equal; CIE, CFI and LSDA agree. Both are called from the MessagePack and JSON readers of `Action`.', '## What it shows', '`data` has exactly one newtype layer around the byte-string reader. For a sequence and for a map, each reader tests', 'the content for tag 19 (`Newtype`) one time and calls the visitor `0x3b54430` / `0x3b54b10` for either outcome: four call sites. The model of', 'RE-001-i3912-evm-bytes-content-reader had two layers, `Unvalidated<EvmBytes>`; its readers are 2,748 and 2,081 bytes, with the content test', 'in an outlined `deserialize_newtype_struct`. `field.patch` removes the outer layer; nothing else changes.', 'The bytes do not say whether that single layer is `Unvalidated<_>` over a plain byte type or a named newtype like `EvmBytes`; both are the', 'same code. `src/node115-alt-trading-action-deserialize` declares `Unvalidated<EvmBytes>`, which needs a look against this. It was not changed.', '## Reproduce', 'From the repository root, rustc and cargo 1.95.0, offline, no target code executed:', '```', 'bash research/work-items/RE-001-i3912-evm-raw-tx-content-readers/build.sh work/evm-raw-1    # about a minute', 'python3 -B research/work-items/RE-001-i3912-evm-raw-tx-content-readers/check.py --build work/evm-raw-1', 'python3 -B research/work-items/RE-001-i3912-evm-raw-tx-content-readers/check.py', '```', 'Two fresh builds in different directories gave the same `census.json` and `bodies.bin`. `offline.log` is the output of the last command.', 'The unit count (8) is a build choice. With legacy symbol names, `0x399b640` also matched at 2 and 4 units and `0x3a14ee0` did not.', '## Checks', '- Positive: whole FDE, CIE, CFI and LSDA equality; every relocated field resolved; the visitor is called at four places in each body.', '- Corruption: a changed opcode byte and a changed LSDA byte are rejected.', '## Gaps', '- The MessagePack visitor `0x3b54430` (1,760 bytes) is 1,737 bytes in this eight-unit build. The packet named above matches it at four units.', '  No single build has both. All other callees that the build contains are equal outside relocations.', "- The harness uses serde_json 1.0.157, taken over from that packet. The node's version was not checked here."]

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['c2ea573c6e567b0b54f017dd03b4a4aa4866dfec703924ba71bcdcb999873ee5  bodies.bin', '4e7b6390bdb77e53e1185d430eabb1b6c5c95c614f233a2cff71284e0be6da28  build.sh', '07b80664d5ef82ddad0ba2de5b771d401dfbc5e5c6e4d27aab2703f03a8fec9d  census.json', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '85743d9f17e841ee2344b7303e0d19dcbbcf1457b74770d54a11a5f735a2f155  field.patch', '0343cbe63a896b20a9ffe0c5676cbf10524c7b8bc33a0768098c1b301269b3d1  offline.log', '937558deeae763cf462a7e4e78201e727d713139fd6ba0093a4ab7c6cc7bde47  plan.json', '00410b41e8b680b025717d4950b6e9e27ebc7cc78a64305c45533862a57b2140  README.md']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

def sha(b):
    return hashlib.sha256(b).hexdigest()


def plain(symbol):
    """Legacy names end in a hash of the build directory."""
    return re.sub(r'::h[0-9a-f]{16}\b', '', symbol)


def functions(folder):
    """{symbol: {(body, relocated offsets)}} of one build."""
    out = collections.defaultdict(set)
    for path in base.objects(folder, ''):
        for name, body, rel, *_ in base.Obj(path).funcs:
            out[name].add((body, tuple((off, kind) for off, kind, *_ in rel)))
    return out


def compare_masked(body, target, rel):
    masked = {o + i for o, kind in rel for i in range(8 if kind == 1 else 4)}
    return sum(x != y for i, (x, y) in enumerate(zip(body, target)) if i not in masked)


def callees(t, funcs, fn, start):
    """Every direct call or jump whose callee is in the build: does that body equal the target's callee?"""
    out = {}
    for off, kind, sym, addend in fn[2]:
        if kind not in (2, 4) or addend != -4 or sym.name not in funcs:
            continue
        dst = start + off + 4 + int.from_bytes(t.read(start + off, 4), 'little', signed=True)
        if dst not in t.fde:
            continue
        size = t.fde[dst] - dst
        best = min((abs(len(b) - size), compare_masked(b, t.read(dst, size), r) if len(b) == size else -1, len(b)) for b, r in funcs[sym.name])
        row = {'symbol': plain(base.demangle([sym.name])[0])[:240], 'target_size': size, 'built_size': best[2],
               'fixed_differences': best[1] if best[1] >= 0 else None}
        assert out.setdefault(hex(dst), row) == row, hex(dst)
    return out


def compare(out):
    t, plan = base.Target(), json.loads((HERE / 'plan.json').read_text())
    want = census.wanted()[1]
    assert sum(len(r['starts']) for r in plan['records']) == len(want)
    pool, where, windows, extra, cache = bytearray(), {}, [], {}, {}
    for rec in sorted(plan['records'], key=lambda r: min(int(a, 16) for a in r['starts'])):
        folder = Path(out) / rec['build']
        if folder not in cache:
            cache[folder] = (census.pairs(t, [folder]), functions(folder))
        found, funcs = cache[folder]
        for a in (int(x, 16) for x in rec['starts']):
            good = []
            for o, f, name in found.get(a, ()):
                counts, bad = census.operands(t, o, f, a)
                if not bad:
                    good.append((name, f, counts, o))
            assert good and len({g[1][1] for g in good}) == 1, hex(a)
            name, f, counts, o = min(good, key=lambda g: g[0])
            body, target = f[1], t.read(a, len(f[1]))
            path = next(p for p in base.objects(folder, '') if f[0].encode() in p.read_bytes()
                        and any(x[0] == f[0] and x[1] == body for x in base.Obj(p).funcs))
            (_, raw, _, cie, cfi, lsda), = [x for x in U.object_frames(OBJ.Object(path.read_bytes()), {len(body)}) if x[0] == f[0]]
            assert raw == body
            fr = frames.get(a)
            assert fr['size'] == len(body) and U.compare(fr, frames.read, cie, cfi, lsda) == 0, hex(a)
            if body not in where:
                where[body] = len(pool)
                pool += body
            rel = [{'offset': x, 'type': k, 'addend': d} for x, k, _, d in f[2]]
            r = census.byte_progress.compare(body, target, rel)
            assert r['relocation_qualified']
            windows.append({'start': a, 'end': t.fde[a], 'component': rec['component'], 'record': rec['type'], 'build': rec['build'],
                            'symbol': plain(name)[:400], 'offset': where[body], 'body_sha256': sha(body), 'target_body_sha256': sha(target),
                            'raw_equal_bytes': r['raw_equal_bytes'], 'operands': dict(sorted(counts.items())), 'relocations': rel})
            extra[hex(a)] = {'cie': cie.hex(), 'cfi': cfi.hex(), 'lsda': None if lsda is None else lsda.hex(), 'callees': callees(t, funcs, f, a)}
    order = sorted(windows, key=lambda w: w['start'])
    return {'target_sha256': base.SHA, 'windows_total': len(order), 'bytes_total': sum(w['end'] - w['start'] for w in order),
            'raw_equal_bytes': sum(w['raw_equal_bytes'] for w in order), 'unique_bodies': len(where), 'windows': order,
            'frames': dict(sorted(extra.items()))}, bytes(pool)


def check(doc, pool):
    census.verify()
    t = base.Target()
    assert [w['start'] for w in doc['windows']] == sorted(census.wanted()[1])
    for w in doc['windows']:
        a, e = w['start'], w['end']
        x, fr = doc['frames'][hex(a)], frames.get(a)
        cie, cfi, lsda = (None if x[k] is None else bytes.fromhex(x[k]) for k in ('cie', 'cfi', 'lsda'))
        assert fr['size'] == e - a and U.compare(fr, frames.read, cie, cfi, lsda) == 0
        if lsda:                               # corruption control for the unwind comparison
            try:
                U.compare(fr, frames.read, cie, cfi, lsda[:-1] + bytes([lsda[-1] ^ 1]))
            except Exception:
                pass
            else:
                raise AssertionError('LSDA not compared')
        print(hex(a), hex(e), w['record'], w['build'], 'size', e - a, 'raw', w['raw_equal_bytes'], 'relocated fields', len(w['relocations']),
              'FDE', hex(fr['fde']), 'LSDA', hex(fr['lsda']) if fr['lsda'] else None, w['operands'])
        for dst, c in sorted(x['callees'].items()):
            assert t.fde[int(dst, 16)] - int(dst, 16) == c['target_size']
            if c['fixed_differences'] != 0:
                print('  callee', dst, c['target_size'], 'built', c['built_size'], 'fixed differences', c['fixed_differences'], c['symbol'][:110])
    by = {w['start']: w for w in doc['windows']}
    # Both readers call the registered EvmBytes visitor of their error type directly, at the same four places as the build.
    # That packet matches the MessagePack visitor (1,760 bytes) at four units; at the eight used here it is 1,737 bytes.
    for a, visitor, built in ((0x3a14ee0, '0x3b54430', 1737), (0x399b640, '0x3b54b10', 1444)):
        c = doc['frames'][hex(a)]['callees'][visitor]
        assert 'EvmBytes' in c['symbol'] and c['built_size'] == built
        sites = [r['offset'] for r in by[a]['relocations'] if r['type'] in (2, 4)
                 and a + r['offset'] + 4 + int.from_bytes(t.read(a + r['offset'], 4), 'little', signed=True) == int(visitor, 16)]
        assert len(sites) == 4
        body = bytearray(pool[by[a]['offset']:][:by[a]['end'] - a])
        rel = [(r['offset'], r['type']) for r in by[a]['relocations']]
        assert compare_masked(body, t.read(a, len(body)), rel) == 0
        body[sites[0] - 1] ^= 1                                               # corruption control: one opcode byte
        assert compare_masked(body, t.read(a, len(body)), rel) == 1
    print(len(by), 'functions', doc['bytes_total'], 'bytes', doc['unique_bodies'], 'bodies')


if __name__ == '__main__':
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    p = argparse.ArgumentParser()
    p.add_argument('--build')
    p.add_argument('--write', action='store_true')
    p.add_argument('--register', action='store_true')
    a = p.parse_args()
    js, binary = HERE / 'census.json', HERE / 'bodies.bin'
    if a.build:
        doc, pool = compare(a.build)
        text = json.dumps(doc, separators=(',', ':')) + '\n'
        if a.write:
            js.write_text(text)
            binary.write_bytes(pool)
        else:
            assert text == js.read_text() and pool == binary.read_bytes()
            print('fresh build equals the stored bodies')
    check(json.loads(js.read_text()), binary.read_bytes())
    if a.register:
        census.register()
