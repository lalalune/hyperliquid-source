#!/usr/bin/env python3
"""Offline verifier and negative-control suite for RE-001-i3917-bridge-abi-and-state-serialize."""
import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))

from byte_progress import compare
from elf_index import sections
from fde_extents import eh_frame_records

TARGET_REL = 'artifacts/node/115/hl-node'
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_obj(path: Path):
    d = path.read_bytes()
    e_shoff = struct.unpack_from('<Q', d, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', d, 58)
    shs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        (
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
            sh_link, sh_info, sh_addralign, sh_entsize,
        ) = struct.unpack_from('<IIQQQQIIQQ', d, o)
        shs.append({
            'idx': i, 'name_off': sh_name, 'type': sh_type, 'flags': sh_flags,
            'offset': sh_offset, 'size': sh_size, 'info': sh_info, 'entsize': sh_entsize,
        })
    st = shs[e_shstrndx]
    strtab = d[st['offset']:st['offset'] + st['size']]
    for s in shs:
        end = strtab.index(b'\x00', s['name_off'])
        s['name'] = strtab[s['name_off']:end].decode('utf-8', 'replace')
    relas = {}
    for s in shs:
        if s['type'] == 4:
            rels = []
            for ro in range(s['offset'], s['offset'] + s['size'], s['entsize']):
                r_offset, r_info, r_addend = struct.unpack_from('<QQq', d, ro)
                rels.append({
                    'offset': int(r_offset),
                    'width': 4,
                    'kind': int(r_info & 0xffffffff),
                    'addend': int(r_addend),
                })
            relas[s['info']] = rels
    return [
        (s['name'], d[s['offset']:s['offset'] + s['size']], relas.get(s['idx'], []))
        for s in shs
        if s['name'].startswith('.text.') and s['size'] > 0
    ]


def verify_records(target_bytes: bytes, doc: dict, bodies: bytes):
    if sha256_bytes(target_bytes) != TARGET_SHA:
        raise ValueError('Target ELF SHA-256 mismatch')
    if doc['target']['sha256'] != TARGET_SHA:
        raise ValueError('records.json target SHA-256 mismatch')
    if sha256_bytes(bodies) != doc['summary']['bodies_bin_sha256']:
        raise ValueError('bodies.bin SHA-256 mismatch')

    secs = {s['name']: s for s in sections(target_bytes)}
    ttext = secs['.text']
    tro = secs['.rodata']
    _, raw_fdes = eh_frame_records(target_bytes, list(secs.values()))
    fdes = {row['start']: row['end'] for row in raw_fdes}

    seen = []
    for rec in doc['records']:
        s, e, sz = rec['start'], rec['end'], rec['size']
        if e - s != sz or fdes.get(s) != e:
            raise ValueError(f'FDE extent mismatch for {rec["id"]}: {hex(s)}..{hex(e)}')
        for ps, pe in seen:
            if s < pe and e > ps:
                raise ValueError(f'Overlapping record {rec["id"]}')
        seen.append((s, e))

        toff = ttext['offset'] + s - ttext['address']
        tbody = target_bytes[toff:toff + sz]
        if sha256_bytes(tbody) != rec['target_body_sha256']:
            raise ValueError(f'Target body SHA-256 mismatch for {rec["id"]}')

        sbody = bodies[rec['source_offset']:rec['source_offset'] + sz]
        if len(sbody) != sz or sha256_bytes(sbody) != rec['source_body_sha256']:
            raise ValueError(f'Source body SHA-256 mismatch for {rec["id"]}')

        res = compare(sbody, tbody, rec['relocations'])
        if not res['relocation_qualified'] or res != rec['comparison']:
            raise ValueError(f'Comparison mismatch for {rec["id"]}')

        for anc in rec.get('rodata_anchors', []):
            rva = int(anc['rodata_va'], 16)
            roff = tro['offset'] + rva - tro['address']
            raw = target_bytes[roff:roff + len(anc['field'])]
            if raw != anc['field'].encode('ascii'):
                raise ValueError(f'Rodata anchor mismatch for {anc}')

        for cva_hex in rec.get('direct_callers_in_0x4526230', []):
            cva = int(cva_hex, 16)
            coff = ttext['offset'] + cva - ttext['address']
            if target_bytes[coff] != 0xe8:
                raise ValueError(f'Expected CALL opcode at {cva_hex}')
            rel = struct.unpack_from('<i', target_bytes, coff + 1)[0]
            if cva + 5 + rel != s:
                raise ValueError(f'Caller {cva_hex} target mismatch for {rec["id"]}')

    return len(doc['records'])


def run_negative_controls(target_bytes: bytes, doc: dict, bodies: bytes):
    secs = {s['name']: s for s in sections(target_bytes)}
    ttext = secs['.text']
    controls = {}

    # NC1: flipped non-relocation byte in first-party 0x44d27a0 must fail relocation_qualified
    rec0 = doc['records'][0]
    s0, sz0 = rec0['start'], rec0['size']
    tbody0 = target_bytes[ttext['offset'] + s0 - ttext['address']:ttext['offset'] + s0 - ttext['address'] + sz0]
    sbody0 = bytearray(bodies[rec0['source_offset']:rec0['source_offset'] + sz0])
    sbody0[0] ^= 0x01
    res_flip = compare(bytes(sbody0), tbody0, rec0['relocations'])
    assert not res_flip['relocation_qualified'] and 0 in res_flip['non_relocation_difference_offsets']
    controls['NC1_non_reloc_byte_flip_rejected'] = True

    # NC2: truncated source extent must raise ValueError
    try:
        compare(bytes(sbody0[:-1]), tbody0, rec0['relocations'])
        raise AssertionError('Truncated body unexpectedly accepted')
    except ValueError:
        controls['NC2_truncated_extent_rejected'] = True

    # NC3: out-of-bounds relocation must raise ValueError
    bad_relocs = list(rec0['relocations']) + [{'offset': sz0 - 2, 'width': 4, 'kind': 2, 'addend': -4}]
    try:
        compare(bodies[rec0['source_offset']:rec0['source_offset'] + sz0], tbody0, bad_relocs)
        raise AssertionError('Out-of-bounds relocation unexpectedly accepted')
    except ValueError:
        controls['NC3_oob_relocation_rejected'] = True

    # NC4: overlapping relocation must raise ValueError
    ovlp_relocs = list(rec0['relocations']) + [dict(rec0['relocations'][0])]
    try:
        compare(bodies[rec0['source_offset']:rec0['source_offset'] + sz0], tbody0, ovlp_relocs)
        raise AssertionError('Overlapping relocation unexpectedly accepted')
    except ValueError:
        controls['NC4_overlapping_relocation_rejected'] = True

    # NC5: corrupted target ELF digest must raise ValueError
    bad_target = bytearray(target_bytes[:64])
    bad_target[0] ^= 0xff
    try:
        verify_records(bytes(bad_target), doc, bodies)
        raise AssertionError('Corrupted target digest unexpectedly accepted')
    except ValueError:
        controls['NC5_corrupted_target_digest_rejected'] = True

    # NC6: corrupted rodata anchor in 0x44d27a0 must raise ValueError
    bad_doc = json.loads(json.dumps(doc))
    bad_doc['records'][0]['rodata_anchors'][0]['field'] = 'eth_id_to_deposit_voteX'
    try:
        verify_records(target_bytes, bad_doc, bodies)
        raise AssertionError('Corrupted rodata anchor unexpectedly accepted')
    except ValueError:
        controls['NC6_corrupted_rodata_anchor_rejected'] = True

    # NC7: flipped non-relocation byte in each of the 4 ABI encoders must fail
    for rec in doc['records'][1:]:
        s, sz = rec['start'], rec['size']
        tb = target_bytes[ttext['offset'] + s - ttext['address']:ttext['offset'] + s - ttext['address'] + sz]
        sb = bytearray(bodies[rec['source_offset']:rec['source_offset'] + sz])
        sb[0] ^= 0x01
        r = compare(bytes(sb), tb, rec['relocations'])
        assert not r['relocation_qualified']
    controls['NC7_all_abi_encoders_byte_flip_rejected'] = True

    return controls


def rebuild_and_verify(doc: dict, bodies: bytes):
    with tempfile.TemporaryDirectory(prefix='re001-i3917-b1-') as tmp:
        env = os.environ.copy()
        env['RUSTFLAGS'] = '-C save-temps'
        env['CARGO_BUILD_JOBS'] = '4'
        for hname, obj_prefix in [('harness_state', 'hl_node115_serialize_wave5_census'), ('harness_abi', 'proto_bridge_abi')]:
            tdir = Path(tmp) / hname
            env['CARGO_TARGET_DIR'] = str(tdir)
            subprocess.run(
                [
                    'cargo', '+1.95.0', 'build', '--release', '--offline', '--locked',
                    '--manifest-path', str(PACKET_DIR / hname / 'Cargo.toml'),
                ],
                check=True,
                env=env,
            )
            objs = [
                p for p in sorted((tdir / 'release/deps').glob(f'{obj_prefix}-*.rcgu.o'))
                if not p.name.endswith('.rcgu.o.rcgu.o')
            ]
            for rec in doc['records']:
                if rec['harness'] != hname:
                    continue
                expected_body = bodies[rec['source_offset']:rec['source_offset'] + rec['size']]
                found = False
                for obj in objs:
                    for sname, code, rels in parse_obj(obj):
                        if len(code) == rec['size'] and code == expected_body and rels == rec['relocations']:
                            found = True
                            break
                    if found:
                        break
                if not found:
                    raise ValueError(f'Offline rebuild did not reproduce {rec["id"]}')


EXPECTED_RECORDS_JSON_SHA256 = 'd69cb4017d027b60d7d828a764b6edf73fec6cd02c01eb7186bc0cbff03a4df4'

def records_json_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_RECORDS_JSON_SHA256 else 'records.json'

EXPECTED_BODIES_BIN_SHA256 = 'bc02f86ca4ebaa1114e6fe843e3c30674097b91ba66b524f6a162c61adccba77'

def bodies_bin_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_BODIES_BIN_SHA256 else 'bodies.bin'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if records_json_exact_mismatch(open(_exact_dir / 'records.json', 'rb').read()):
        raise AssertionError('records.json exact mismatch')
    if bodies_bin_exact_mismatch(open(_exact_dir / 'bodies.bin', 'rb').read()):
        raise AssertionError('bodies.bin exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--rebuild', action='store_true')
    args = ap.parse_args()

    target_bytes = (ROOT / TARGET_REL).read_bytes()
    doc = json.loads((PACKET_DIR / 'records.json').read_text())
    bodies = (PACKET_DIR / 'bodies.bin').read_bytes()

    count = verify_records(target_bytes, doc, bodies)
    controls = run_negative_controls(target_bytes, doc, bodies) if args.self_test else {}
    if args.rebuild:
        rebuild_and_verify(doc, bodies)
    print(json.dumps({
        'packet': doc['packet'],
        'verified_records': count,
        'total_bytes': doc['summary']['total_bytes'],
        'first_party_bytes': doc['summary']['first_party_bytes'],
        'vendored_bytes': doc['summary']['vendored_bytes'],
        'negative_controls': controls,
        'rebuilt': bool(args.rebuild),
    }, indent=2))


if __name__ == '__main__':
    main()
