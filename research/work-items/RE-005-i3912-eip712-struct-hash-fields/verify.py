#!/usr/bin/env python3
"""Verify (and with --generate, produce) RE-005-i3912-eip712-struct-hash-fields evidence for node 115."""
from __future__ import annotations

import argparse
import bisect
import glob
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
_spec = importlib.util.spec_from_file_location(
    'builders', ROOT / 'research/work-items/RE-005-i3912-eip712-type-builders/verify.py')
B = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(B)

import byte_progress  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

WORK_ITEM = 'RE-005-i3912-eip712-struct-hash-fields'
PRIOR = ROOT / 'research/work-items/RE-005-i3912-eip712-struct-hashes'
TEXT_VALUES = {'agent_name': 's', 'abstraction': 'disabled', 'choice': 'no', 'category': 'ecosystem', 'address_encoding': 'base58'}
CHAIN_NAMES = [b'Local', b'Sandbox', b'Testnet', b'Mainnet']
VALUES = {'string': 's', 'address': '01' * 20, 'uint64': 5, 'uint32': 7, 'bool': True, 'bytes': bytes([1, 2]), 'bytes32': bytes([7]) * 32}


def struct_hash_map(node: bytes, sec: dict) -> dict[str, list[str]]:
    '''Find, for every builder, the single FDE that calls it through its GOT slot.'''
    t = sec['.text']
    tx = node[t['offset'] : t['offset'] + t['size']]
    fr = sorted((x['start'], x['end']) for x in fde_extents(node)[1])
    starts = [x[0] for x in fr]
    rd = sec['.rela.dyn']
    want = {int(s['start'], 16) for s in B.SPECS}
    slots = {o: a for o, i, a in struct.iter_unpack('<QQq', node[rd['offset'] : rd['offset'] + rd['size']]) if a in want}
    out: dict[str, set] = {}
    for m in re.finditer(re.escape(bytes([0xFF, 0x15])), tx):
        va = t['address'] + m.start()
        d = va + 6 + struct.unpack_from('<i', tx, m.start() + 2)[0]
        if d in slots:
            k = bisect.bisect_right(starts, va) - 1
            out.setdefault(hex(slots[d]), set()).add(fr[k])
    assert all(len(v) == 1 for v in out.values()) and len(out) == len(B.SPECS)
    return {k: [hex(a), hex(e)] for k, (a, e) in ((k, next(iter(v))) for k, v in out.items())}


def glob_dat(node: bytes, sec: dict) -> dict[int, str]:
    """R_X86_64_GLOB_DAT slots and the dynamic symbol names they name."""
    rd, ds, dstr = sec['.rela.dyn'], sec['.dynsym'], sec['.dynstr']
    out = {}
    for o, i, _ in struct.iter_unpack('<QQq', node[rd['offset'] : rd['offset'] + rd['size']]):
        if i & 0xFFFFFFFF == 6:
            nm = struct.unpack_from('<I', node, ds['offset'] + 24 * (i >> 32))[0]
            a = dstr['offset'] + nm
            out[o] = node[a : node.index(bytes(1), a)].decode()
    return out


GLOB: dict[int, str] = {}


def word(value) -> bytes:
    return value.to_bytes(32, 'big')


def encode_field(t: str, v) -> bytes:
    if t == 'string':
        return B.keccak256(v.encode())
    if t == 'bytes':
        return B.keccak256(v)
    if t == 'address':
        raw = bytes.fromhex(v)
        if len(raw) != 20:
            raise ValueError('address field is %d bytes' % len(raw))
        return bytes(12) + raw
    if t == 'bool':
        if v not in (True, False):
            raise ValueError('bool field is %r' % (v,))
        return word(int(v))
    if t == 'bytes32':
        if len(v) != 32:
            raise ValueError('bytes32 field is %d bytes' % len(v))
        return v
    return word(v)


def expected_struct_hash(spec: dict) -> str:
    th = B.keccak256(B.encode_type(spec).encode())
    data = th + B.keccak256(b'Mainnet') + b''.join(encode_field(t, TEXT_VALUES.get(k, VALUES[t])) for k, t in zip(spec['keys'], spec['types']))
    return B.keccak256(data).hex()


def chain_table(node, sec, rel, dest) -> bool:
    if not all(dest + 8 * i in rel for i in range(4)):
        return False
    names = []
    for i in range(4):
        _, p = B.file_off(sec, rel[dest + 8 * i])
        names.append(node[p : p + len(CHAIN_NAMES[i])])
    return names == CHAIN_NAMES


def bind(node, sec, frames, rel, builder: int, s: int, e: int, rels) -> list[dict]:
    '''Resolve every relocation of a rebuilt struct hash at its #115 site.'''
    body = B.target_body(node, sec, s, e)
    if not GLOB:
        GLOB.update(glob_dat(node, sec))
    seen = {'type_hash_call': 0, 'chain_name_table': 0, 'chain_length_table': 0}
    out = []
    for r in rels:
        dest = s + r['offset'] - r['addend'] + struct.unpack_from('<i', body, r['offset'])[0]
        sname, off = B.file_off(sec, dest)
        x = {**r, 'target_va': hex(dest), 'section': sname}
        if r['kind'] in B.GOT_KINDS and dest in GLOB:
            x['binding_kind'], x['dynamic_symbol'] = 'got_glob_dat', GLOB[dest]
        elif r['kind'] in B.GOT_KINDS:
            assert dest in rel, f'GOT slot {hex(dest)} has no R_X86_64_RELATIVE'
            x['got_target_va'] = hex(rel[dest])
            x['binding_kind'] = 'type_hash_call' if rel[dest] == builder else 'got_relative'
        elif sname == '.plt':
            x['binding_kind'] = 'plt_call'
        elif dest in frames:
            x['binding_kind'] = 'fde_call'
        elif sname == '.data.rel.ro' and chain_table(node, sec, rel, dest):
            x['binding_kind'] = 'chain_name_table'
        elif sname == '.rodata' and list(struct.unpack_from('<4Q', node, off)) == [len(n) for n in CHAIN_NAMES]:
            x['binding_kind'] = 'chain_length_table'
        else:
            x['binding_kind'] = 'data_reference'
            x['bytes_hex'] = node[off : off + 16].hex()
        if x['binding_kind'] in seen:
            seen[x['binding_kind']] += 1
        out.append(x)
    assert set(seen.values()) == {1}, (hex(s), seen)
    return out


def extract(build: Path) -> dict[str, dict]:
    funcs = [f for p in sorted(glob.glob(str(build / '*.o'))) for f in B.parse_obj_funcs(Path(p))]
    found = {}
    for spec in B.SPECS:
        tag = 'A' + spec['start'][2:]
        for kind in ('type_hash', 'struct_hash'):
            hits = [f for f in funcs if tag in f['symbol'] and kind in f['symbol']]
            assert len(hits) == 1, (tag, kind, len(hits))
            found[(spec['start'], kind)] = hits[0]
    return found


def classify(node, sec, smap, found) -> dict[str, list]:
    res = {'type_hash': [], 'struct_hash': [], 'unmatched': []}
    for spec in B.SPECS:
        for kind, (s, e) in (('type_hash', (spec['start'], spec['end'])), ('struct_hash', smap[spec['start']])):
            fn = found[(spec['start'], kind)]
            tb = B.target_body(node, sec, int(s, 16), int(e, 16))
            ok = len(fn['body']) == len(tb) and byte_progress.compare(fn['body'], tb, fn['relocations'])['relocation_qualified']
            (res[kind] if ok else res['unmatched']).append((spec, kind, s, e, len(fn['body']), len(tb)))
    return res


def check_hashes(text: str) -> None:
    got = dict(line.split() for line in text.splitlines())
    assert len(got) == len(B.SPECS)
    for spec in B.SPECS:
        assert got[spec['start']] == expected_struct_hash(spec), spec['start']


def generate(build: Path, delta: Path) -> None:
    node, sec, frames, rel = B.load_node()
    smap = struct_hash_map(node, sec)
    assert smap == json.loads((PRIOR / 'struct-hash-map.json').read_text(encoding='utf-8'))
    for rep in ('1', '2'):
        check_hashes((build / rep / 'hashes.txt').read_text(encoding='utf-8'))
        print(f'build {rep}: {len(B.SPECS)}/{len(B.SPECS)} printed struct hashes equal the EIP-712 encodeData hash')
    f1, f2 = extract(build / '1'), extract(build / '2')
    for k in f1:
        assert f1[k]['body'] == f2[k]['body'] and f1[k]['relocations'] == f2[k]['relocations'], k
    res = classify(node, sec, smap, f1)
    print(f"type_hash: {len(res['type_hash'])}/40 relocation-qualified (already registered by RE-005-i3912-eip712-type-builders)")
    print(f"struct_hash: {len(res['struct_hash'])}/40 relocation-qualified")
    for spec, kind, s, e, nb, nt in res['unmatched']:
        print(f"unmatched {kind} {spec['name']} {s}..{e}: rebuilt {nb} B vs target {nt} B")
    rebuilt, records = bytearray(), []
    prior = {x[1] for x in json.loads((PRIOR / 'records.json').read_text(encoding='utf-8'))['summary']['unmatched_struct_hashes']}
    new = [x for x in res['struct_hash'] if x[2] in prior]
    print(f'struct_hash newly matched (unmatched in RE-005-i3912-eip712-struct-hashes): {len(new)}/{len(prior)}')
    for spec, kind, s, e, _, _ in new:
        fn = f1[(spec['start'], kind)]
        si, ei = int(s, 16), int(e, 16)
        assert frames[si]['end'] == ei
        tb = B.target_body(node, sec, si, ei)
        records.append({
            'id': f'node115-fp-i3912-eip712-struct-hash-{s[2:]}', 'component': 'action-wire', 'target': 'node115',
            'label': f"action-wire EIP-712 struct hash HyperliquidTransaction:{spec['name']} ({s}, type builder {spec['start']})",
            'start': si, 'end': ei, 'length': ei - si, 'lsda': frames[si].get('lsda'), 'builder': spec['start'],
            'encode_type': B.encode_type(spec), 'source_offset': len(rebuilt), 'source_body_sha256': B.sha(fn['body']),
            'target_body_sha256': B.sha(tb), 'compiled_symbol': fn['symbol'], 'relocations': fn['relocations'],
            'resolved_relocations': bind(node, sec, frames, rel, int(spec['start'], 16), si, ei, fn['relocations']),
            'comparison': byte_progress.compare(fn['body'], tb, fn['relocations']),
        })
        rebuilt += fn['body']
    (PACKET / 'rebuilt.bin').write_bytes(bytes(rebuilt))
    summary = {
        'fdes': len(records), 'total_bytes': sum(r['length'] for r in records),
        'non_relocation_bytes': sum(r['comparison']['non_relocation_bytes'] for r in records),
        'equal_non_relocation_bytes': sum(r['comparison']['equal_non_relocation_bytes'] for r in records),
        'relocation_qualified_fdes': sum(r['comparison']['relocation_qualified'] for r in records),
        'total_relocations': sum(len(r['relocations']) for r in records),
        'unmatched_struct_hashes': [[x[0]['name'], x[2], x[4], x[5]] for x in res['unmatched']],
        'struct_hashes_matching_in_this_build': len(res['struct_hash']),
    }
    doc = {'work_item': WORK_ITEM, 'issue': 3912, 'component': 'action-wire', 'target_binary': B.TARGET_REL,
           'target_sha256': B.TARGET_SHA256, 'toolchain': 'rustc 1.95.0 (59807616e 2026-04-14)',
           'flags': 'network and typed rlibs: -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=8 -Cembed-bitcode=yes; driver: -Clto=thin',
           'rebuilt_sha256': B.sha(bytes(rebuilt)), 'rebuilt_bytes': len(rebuilt), 'records': records, 'summary': summary}
    rec = PACKET / 'records.json'
    rec.write_text(json.dumps(doc, indent=1) + '\n', encoding='utf-8')
    rr, br = str(rec.relative_to(ROOT)), str((PACKET / 'rebuilt.bin').relative_to(ROOT))
    basis = ('Exact node #115 .text FDE extent (LSDA not compared) matched by an independent rustc 1.95.0 ThinLTO '
             'clean-room rebuild; type-hash GOT call bound to the paired builder, chain tables bound')
    windows = [{
        'id': r['id'], 'label': r['label'], 'component': 'action-wire', 'target': 'node115',
        'start': r['start'], 'end': r['end'], 'target_body_sha256': r['target_body_sha256'],
        'source': {'path': br, 'encoding': 'binary', 'offset': r['source_offset'], 'body_sha256': r['source_body_sha256']},
        'source_kind': 'first-party clean-room rebuild', 'boundary_basis': basis, 'evidence': rr,
        'relocations': {'path': rr, 'pointer': ['records', i, 'relocations']},
    } for i, r in enumerate(records)]
    delta.parent.mkdir(parents=True, exist_ok=True)
    body = {'schema_version': 1, 'work_item': WORK_ITEM, 'issue': 3912,
            'evidence_sha256': {rr: B.sha(rec.read_bytes()), br: B.sha(bytes(rebuilt))}, 'windows': windows}
    delta.write_text(json.dumps(body, indent=1) + '\n', encoding='utf-8')
    print(f'generated {len(records)} records')


def self_test() -> None:
    node, sec, frames, rel = B.load_node()
    smap = struct_hash_map(node, sec)
    assert smap == json.loads((PRIOR / 'struct-hash-map.json').read_text(encoding='utf-8'))
    doc = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))
    rebuilt = (PACKET / 'rebuilt.bin').read_bytes()
    assert doc['target_sha256'] == B.TARGET_SHA256 and B.sha(rebuilt) == doc['rebuilt_sha256']
    by_builder = {s['start']: s for s in B.SPECS}
    mut = shifted = 0
    for r in doc['records']:
        spec = by_builder[r['builder']]
        s, e = r['start'], r['end']
        assert smap[r['builder']] == [hex(s), hex(e)] and frames[s]['end'] == e
        tb = B.target_body(node, sec, s, e)
        sb = rebuilt[r['source_offset'] : r['source_offset'] + r['length']]
        assert B.sha(tb) == r['target_body_sha256'] and B.sha(sb) == r['source_body_sha256']
        cmp = byte_progress.compare(sb, tb, r['relocations'])
        assert cmp == r['comparison'] and cmp['relocation_qualified']
        assert bind(node, sec, frames, rel, int(spec['start'], 16), s, e, r['relocations']) == r['resolved_relocations']
        assert r['encode_type'] == B.encode_type(spec)
        covered = {x['offset'] + k for x in r['relocations'] for k in range(4)}
        i = next(i for i in range(len(sb)) if i not in covered)
        bad = bytearray(sb)
        bad[i] ^= 1
        mut += not byte_progress.compare(bytes(bad), tb, r['relocations'])['relocation_qualified']
        try:
            moved = [{**x, 'offset': x['offset'] + 1} for x in r['relocations']]
            shifted += not byte_progress.compare(sb, tb, moved)['relocation_qualified']
        except ValueError:
            shifted += 1
    n = len(doc['records'])
    assert mut == n and shifted == n, (mut, shifted)
    sm = doc['summary']
    print(f"PASS: {sm['relocation_qualified_fdes']}/{n} struct-hash FDEs relocation-qualified ({sm['total_bytes']} B total, "
          f"{sm['equal_non_relocation_bytes']}/{sm['non_relocation_bytes']} non-reloc B, {sm['total_relocations']} relocations bound)")
    print(f'unmatched struct hashes kept as negative results: {len(sm["unmatched_struct_hashes"])}; all struct hashes matching in this build: {sm["struct_hashes_matching_in_this_build"]}/40')
    print(f'controls: {mut}/{n} single-byte mutations rejected, {shifted}/{n} shifted relocation maps rejected')


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument('--generate', type=Path, help='build dir holding 1/ and 2/ from build.sh')
    ap.add_argument('--delta', type=Path, default=Path('work/i3912/delta-eip712-struct-hash-fields.json'))
    ap.add_argument('--count', type=Path, help='count relocation-qualified functions in one build dir')
    ap.add_argument('--self-test', action='store_true')
    a = ap.parse_args()
    if a.generate:
        generate(a.generate, a.delta)
    if a.count:
        node, sec, _, _ = B.load_node()
        res = classify(node, sec, struct_hash_map(node, sec), extract(a.count))
        print(f"{a.count}: type_hash {len(res['type_hash'])}/40, struct_hash {len(res['struct_hash'])}/40 relocation-qualified")
    if a.self_test:
        self_test()


if __name__ == '__main__':
    main()
