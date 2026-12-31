#!/usr/bin/env python3
"""Verify (and with --generate, produce) RE-005-i3912-eip712-type-builders evidence for node 115."""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))

import byte_progress  # noqa: E402
from action_wire_typed_data_115 import keccak256  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

WORK_ITEM = 'RE-005-i3912-eip712-type-builders'
TARGET_REL = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
KEY_HELPER = 0x41C5490
PREFIX = b'HyperliquidTransaction:'
SPECS = json.loads((PACKET / 'specs.json').read_text(encoding='utf-8'))
GOT_KINDS = {9, 41, 42}


def _strict_object_pairs_224_0234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def camel(raw: str) -> str:
    out, upper = '', False
    for ch in raw:
        if ch == '_':
            upper = True
        elif upper:
            out, upper = out + ch.upper(), False
        else:
            out += ch
    return out


def encode_type(spec: dict) -> str:
    fields = ['string hyperliquidChain'] + [f'{t} {camel(k)}' for k, t in zip(spec['keys'], spec['types'])]
    return f"HyperliquidTransaction:{spec['name']}({','.join(fields)})"


def wid(spec: dict) -> str:
    return f"node115-fp-i3912-eip712-type-builder-{spec['start'][2:]}"


def parse_obj_funcs(path: Path) -> list[dict]:
    data = path.read_bytes()
    e_shoff = struct.unpack_from('<Q', data, 40)[0]
    e_shentsize, e_shnum, _ = struct.unpack_from('<HHH', data, 58)
    secs, relas, symtab = [], {}, None
    for i in range(e_shnum):
        _, sh_type, _, _, off, size, link, info = struct.unpack_from('<IIQQQQII', data, e_shoff + i * e_shentsize)
        secs.append({'offset': off, 'size': size, 'link': link})
        if sh_type == 2:
            symtab = i
        elif sh_type == 4:
            relas[info] = [(o, x & 0xFFFFFFFF, a) for o, x, a in struct.iter_unpack('<QQq', data[off : off + size])]
    st = secs[symtab]
    strtab = secs[st['link']]
    out = []
    for idx in range(st['size'] // 24):
        nm, info, _, shndx, val, size = struct.unpack_from('<IBBHQQ', data, st['offset'] + idx * 24)
        if (info & 0xF) != 2 or size == 0 or shndx >= len(secs):
            continue
        name = data[strtab['offset'] + nm :].split(bytes(1), 1)[0].decode()
        s = secs[shndx]
        rels = [{'offset': o - val, 'width': 4, 'kind': k, 'addend': a} for o, k, a in relas.get(shndx, []) if val <= o < val + size]
        rels.sort(key=lambda r: r['offset'])
        out.append({'symbol': name, 'body': data[s['offset'] + val : s['offset'] + val + size], 'relocations': rels})
    return out


def load_node():
    node = (ROOT / TARGET_REL).read_bytes()
    assert sha(node) == TARGET_SHA256, 'target SHA-256 mismatch'
    sec = {s['name']: s for s in sections(node)}
    frames = {f['start']: f for f in fde_extents(node)[1] if f['section'] == '.text'}
    rd = sec['.rela.dyn']
    rel = {o: a for o, i, a in struct.iter_unpack('<QQq', node[rd['offset'] : rd['offset'] + rd['size']]) if i & 0xFFFFFFFF == 8}
    return node, sec, frames, rel


def file_off(sec: dict, va: int) -> tuple[str, int]:
    for name, s in sec.items():
        if s['address'] and s['address'] <= va < s['address'] + s['size']:
            return name, va - s['address'] + s['offset']
    raise AssertionError(f'{hex(va)} outside known sections')


def target_body(node: bytes, sec: dict, s: int, e: int) -> bytes:
    t = sec['.text']
    return node[s - t['address'] + t['offset'] : e - t['address'] + t['offset']]


def bind(node, sec, frames, rel, spec, rels) -> list[dict]:
    '''Resolve every relocation of the rebuilt body at its #115 site and check what it names.'''
    start = int(spec['start'], 16)
    body = target_body(node, sec, start, int(spec['end'], 16))
    want = list(spec['keys'])
    tmpl = bytes([0xC0, len(spec['name'])]) + spec['name'].encode() + bytes(1)
    seen = {'format_template': 0, 'format_argument_str': 0, 'chain_literal': 0}
    keys, pending, out = [], None, []
    for r in rels:
        dest = start + r['offset'] - r['addend'] + struct.unpack_from('<i', body, r['offset'])[0]
        sname, off = file_off(sec, dest)
        e = {**r, 'target_va': hex(dest), 'section': sname}
        if r['kind'] in GOT_KINDS:
            assert dest in rel, f'GOT slot {hex(dest)} has no R_X86_64_RELATIVE'
            e['binding_kind'], e['got_target_va'] = 'got_relative', hex(rel[dest])
        elif sname == '.plt':
            e['binding_kind'] = 'plt_call'
        elif dest in frames:
            e['binding_kind'] = 'fde_call'
            if dest == KEY_HELPER:
                assert pending is not None, 'key helper call without a key literal'
                keys.append(pending)
                pending = None
        elif sname == '.data.rel.ro':
            ptr = rel[dest]
            assert struct.unpack_from('<Q', node, off + 8)[0] == len(PREFIX)
            _, poff = file_off(sec, ptr)
            assert node[poff : poff + len(PREFIX)] == PREFIX
            e['binding_kind'] = 'format_argument_str'
        elif node[off : off + len(tmpl)] == tmpl:
            e['binding_kind'] = 'format_template'
        elif node[off : off + 16] == b'hyperliquidChain':
            e['binding_kind'] = 'chain_literal'
        else:
            assert len(keys) < len(want), f"{spec['start']}+{r['offset']}: unexpected literal {node[off:off+24]!r} in {sname}"
            k = want[len(keys)]
            assert node[off : off + len(k)] == k.encode(), f"{spec['start']}+{r['offset']}: literal is not {k!r}"
            e['binding_kind'], pending = 'key_literal', k
        if e['binding_kind'] in seen:
            seen[e['binding_kind']] += 1
        out.append(e)
    assert keys == want, (spec['start'], keys)
    assert set(seen.values()) == {1}, (spec['start'], seen)
    return out


def extract(build: Path) -> dict[str, dict]:
    funcs = [f for p in sorted(glob.glob(str(build / '*.o'))) for f in parse_obj_funcs(Path(p))]
    found = {}
    for spec in SPECS:
        hits = [f for f in funcs if f"th_{spec['start'][2:]}" in f['symbol']]
        assert len(hits) == 1, (spec['start'], len(hits))
        found[spec['start']] = hits[0]
    return found


def count_matches(build: Path) -> int:
    node, sec, _, _ = load_node()
    n = 0
    found = extract(build)
    for spec in SPECS:
        fn = found[spec['start']]
        tb = target_body(node, sec, int(spec['start'], 16), int(spec['end'], 16))
        if len(fn['body']) == len(tb) and byte_progress.compare(fn['body'], tb, fn['relocations'])['relocation_qualified']:
            n += 1
    return n


def check_hashes(text: str) -> None:
    got = dict(line.split() for line in text.splitlines())
    assert len(got) == len(SPECS)
    for spec in SPECS:
        assert got[spec['start']] == keccak256(encode_type(spec).encode()).hex(), spec['start']


def generate(build: Path, delta: Path) -> None:
    node, sec, frames, rel = load_node()
    b1, b2 = extract(build / '1'), extract(build / '2')
    for rep in ('1', '2'):
        check_hashes((build / rep / 'hashes.txt').read_text(encoding='utf-8'))
        print(f'build {rep}: {len(SPECS)}/{len(SPECS)} printed type hashes equal keccak256(encode_type)')
    rebuilt, records = bytearray(), []
    for spec in SPECS:
        f1, f2 = b1[spec['start']], b2[spec['start']]
        assert f1['body'] == f2['body'] and f1['relocations'] == f2['relocations'], spec['start']
        s, e = int(spec['start'], 16), int(spec['end'], 16)
        assert frames[s]['end'] == e
        tb = target_body(node, sec, s, e)
        cmp = byte_progress.compare(f1['body'], tb, f1['relocations'])
        assert cmp['relocation_qualified'], spec['start']
        records.append({
            'id': wid(spec), 'component': 'action-wire', 'target': 'node115',
            'label': f"action-wire EIP-712 type hash builder HyperliquidTransaction:{spec['name']} ({len(spec['keys']) + 1} fields, {spec['start']})",
            'start': s, 'end': e, 'length': e - s, 'lsda': frames[s].get('lsda'), 'encode_type': encode_type(spec),
            'source_offset': len(rebuilt), 'source_body_sha256': sha(f1['body']), 'target_body_sha256': sha(tb),
            'compiled_symbol': f1['symbol'], 'relocations': f1['relocations'],
            'resolved_relocations': bind(node, sec, frames, rel, spec, f1['relocations']), 'comparison': cmp,
        })
        rebuilt += f1['body']
    (PACKET / 'rebuilt.bin').write_bytes(bytes(rebuilt))
    summary = {
        'fdes': len(records), 'total_bytes': sum(r['length'] for r in records),
        'raw_equal_bytes': sum(r['comparison']['raw_equal_bytes'] for r in records),
        'non_relocation_bytes': sum(r['comparison']['non_relocation_bytes'] for r in records),
        'equal_non_relocation_bytes': sum(r['comparison']['equal_non_relocation_bytes'] for r in records),
        'relocation_qualified_fdes': sum(r['comparison']['relocation_qualified'] for r in records),
        'total_relocations': sum(len(r['relocations']) for r in records),
    }
    doc = {
        'work_item': WORK_ITEM, 'issue': 3912, 'component': 'action-wire', 'target_binary': TARGET_REL,
        'target_sha256': TARGET_SHA256, 'toolchain': 'rustc 1.95.0 (59807616e 2026-04-14)',
        'flags': 'typed rlib: -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=8 -Cembed-bitcode=yes; driver: -Clto=thin',
        'rebuilt_sha256': sha(bytes(rebuilt)), 'rebuilt_bytes': len(rebuilt), 'records': records, 'summary': summary,
    }
    rec = PACKET / 'records.json'
    rec.write_text(json.dumps(doc, indent=1) + '\n', encoding='utf-8')
    rr, br = str(rec.relative_to(ROOT)), str((PACKET / 'rebuilt.bin').relative_to(ROOT))
    basis = ('Exact node #115 .text FDE extent (LSDA not compared) matched by an independent rustc 1.95.0 ThinLTO clean-room rebuild '
             'with bound rodata, format-argument, GOT and callee relocations')
    windows = [{
        'id': r['id'], 'label': r['label'], 'component': 'action-wire', 'target': 'node115',
        'start': r['start'], 'end': r['end'], 'target_body_sha256': r['target_body_sha256'],
        'source': {'path': br, 'encoding': 'binary', 'offset': r['source_offset'], 'body_sha256': r['source_body_sha256']},
        'source_kind': 'first-party clean-room rebuild', 'boundary_basis': basis, 'evidence': rr,
        'relocations': {'path': rr, 'pointer': ['records', i, 'relocations']},
    } for i, r in enumerate(records)]
    delta.parent.mkdir(parents=True, exist_ok=True)
    body = {'schema_version': 1, 'work_item': WORK_ITEM, 'issue': 3912,
            'evidence_sha256': {rr: sha(rec.read_bytes()), br: sha(bytes(rebuilt))}, 'windows': windows}
    delta.write_text(json.dumps(body, indent=1) + '\n', encoding='utf-8')
    print(f'generated {len(records)} records')


def cross_check() -> int:
    """Field names and Solidity types must equal the independent interpreter packet's decoding."""
    path = ROOT / 'research/work-items/action-wire-typed-data-structs-115/eip712.tsv'
    rows = {}
    for line in path.read_text(encoding='utf-8').splitlines()[1:]:
        start, enc, _ = line.split('\t')
        rows[start] = enc
    for spec in SPECS:
        fields = ['string hyperliquidChain'] + [f'{t} {k}' for k, t in zip(spec['keys'], spec['types'])]
        assert rows[spec['start']] == f"HyperliquidTransaction:{spec['name']}({','.join(fields)})", spec['start']
    return len(SPECS)


def self_test() -> None:
    node, sec, frames, rel = load_node()
    doc = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'), object_pairs_hook=_strict_object_pairs_224_0234)
    rebuilt = (PACKET / 'rebuilt.bin').read_bytes()
    assert doc['target_sha256'] == TARGET_SHA256 and sha(rebuilt) == doc['rebuilt_sha256']
    assert [r['start'] for r in doc['records']] == [int(s['start'], 16) for s in SPECS]
    mut = shifted = 0
    for spec, r in zip(SPECS, doc['records']):
        s, e = r['start'], r['end']
        assert frames[s]['end'] == e
        tb = target_body(node, sec, s, e)
        sb = rebuilt[r['source_offset'] : r['source_offset'] + r['length']]
        assert sha(tb) == r['target_body_sha256'] and sha(sb) == r['source_body_sha256']
        cmp = byte_progress.compare(sb, tb, r['relocations'])
        assert cmp == r['comparison'] and cmp['relocation_qualified']
        assert bind(node, sec, frames, rel, spec, r['relocations']) == r['resolved_relocations']
        assert r['encode_type'] == encode_type(spec)
        covered = {x['offset'] + k for x in r['relocations'] for k in range(4)}
        i = next(i for i in range(len(sb)) if i not in covered)
        bad = bytearray(sb)
        bad[i] ^= 1
        mut += not byte_progress.compare(bytes(bad), tb, r['relocations'])['relocation_qualified']
        moved = [{**x, 'offset': x['offset'] + 1} for x in r['relocations']]
        try:
            shifted += not byte_progress.compare(sb, tb, moved)['relocation_qualified']
        except ValueError:
            shifted += 1
    n = len(SPECS)
    assert mut == n and shifted == n, (mut, shifted)
    s = doc['summary']
    print(f"PASS: {s['relocation_qualified_fdes']}/{n} FDEs relocation-qualified ({s['total_bytes']} B total, "
          f"{s['equal_non_relocation_bytes']}/{s['non_relocation_bytes']} non-reloc B, {s['total_relocations']} relocations bound)")
    print(f'cross-check: {cross_check()}/{n} field lists equal action-wire-typed-data-structs-115/eip712.tsv')
    print(f'controls: {mut}/{n} single-byte mutations rejected, {shifted}/{n} shifted relocation maps rejected')


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument('--generate', type=Path, help='build dir holding 1/ and 2/ from build.sh')
    ap.add_argument('--delta', type=Path, default=Path('work/i3912/delta-eip712-type-builders.json'))
    ap.add_argument('--count', type=Path, help='count relocation-qualified builders in one build dir')
    ap.add_argument('--self-test', action='store_true')
    a = ap.parse_args()
    if a.generate:
        generate(a.generate, a.delta)
    if a.count:
        print(f'{a.count}: {count_matches(a.count)}/{len(SPECS)} relocation-qualified')
    if a.self_test:
        self_test()


if __name__ == '__main__':
    main()
