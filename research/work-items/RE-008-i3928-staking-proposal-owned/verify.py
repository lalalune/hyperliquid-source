#!/usr/bin/env python3
"""Preserve full extents for the still-unmatched owned Proposal writer."""
import argparse
import io
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
S = runpy.run_path(str(HERE.parent / 'RE-008-i3928-staking-rmp-low/verify.py'))
require, sha = S['require'], S['sha']
A, B = 0x241d410, 0x241d7c8
CALLS = {0x241d4ae: 0x25e8bf0, 0x241d519: 0x25e8bf0,
         0x241d584: 0x226cf70, 0x241d5c2: 0x2d57390,
         0x241d5fc: 0x24a5850, 0x241d611: 0x2459ba0,
         0x241d626: 0x245a590}


def build(out, thin=True, feature=None):
    env = dict(os.environ, CARGO_TARGET_DIR=str(out),
               RUSTFLAGS='-Csave-temps -Crelocation-model=pie',
               CARGO_PROFILE_RELEASE_LTO='thin' if thin else 'false')
    cmd = ['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked']
    if feature:
        cmd += ['--features', feature]
    subprocess.run(cmd, cwd=HERE, env=env, check=True)
    found = []
    for p in (out/'release/deps').glob('*.o'):
        data = p.read_bytes()
        if data[:4] != b'\x7fELF':
            continue
        obj = ELFFile(io.BytesIO(data))
        sec = obj.get_section_by_name('.text.proposal')
        if sec:
            found.append(S['extract'](obj, sec))
    require(len(found) == 1, 'unique Proposal section')
    return found[0]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    print(HERE.name, S['SHA'], flush=True)
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(sha(data) == S['SHA'], 'target digest')
    elf = ELFFile(io.BytesIO(data))
    sec = elf.get_section_by_name('.text')
    delta = sec['sh_addr']-sec['sh_offset']
    ends = {r['start']:r['end'] for r in S['eh_frame_records'](data)[1]}
    require(ends[A] == B < 0x3000000, 'full FDE')
    for site, dest in {0x21fc01b:A, **CALLS}.items():
        require(data[site-delta] == 0xe8 and
                site+5+struct.unpack_from('<i',data,site-delta+1)[0] == dest,
                'call edge')
    require(0x21fbc60 <= 0x21fc01b < ends[0x21fbc60], 'caller FDE')
    target = data[A-delta:B-delta]
    # Immediate key bytes and field accesses are observations, not names inferred
    # merely from an adjacent string pool or seed comment.
    observations = {
        'title immediate': (0x241d48a, 'c644310465c704317469746c'),
        'description immediate': (0x241d4f8, '48b9646573637269707448890c07c744070774696f6e'),
        'end immediate': (0x241d55f, 'c64431026466c70431656e'),
        'votes at +48': (0x241d5b8, '498d7730'),
        'proposer at +100': (0x241d5f2, '498d7764'),
        'quorum word at +80': (0x241d607, '498b5750'),
        'category dword at +120': (0x241d61c, '418b5778'),
    }
    for label, (a, value) in observations.items():
        require(data[a-delta:a-delta+len(bytes.fromhex(value))] == bytes.fromhex(value), label)
    records = []
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as d:
        out = Path(d)
        compiled = build(out/'a')
        if args.rebuild:
            require(compiled == build(out/'b'), 'clean build drift')
            print('Two clean builds agree, including relocation symbols and literals')
        for name, (body, refs) in [('thin', compiled), ('no-lto', build(out/'plain',False)),
                                  ('renamed-title', build(out/'negative',True,'counterexample'))]:
            require(len(body) != len(target), 'update investigation: equal extents need full comparison')
            records.append(dict(variant=name, source_bytes=len(body), source_sha256=sha(body),
                                source_hex=body.hex(), relocations=refs,
                                comparison_mode='extent-mismatch', matched=False))
            print(name, len(body), 'versus target', len(target), ': unmatched; no truncated comparison')
        require(records[0]['source_sha256'] != records[2]['source_sha256'], 'renamed key must change instructions')
    result = dict(target_sha256=S['SHA'], start=A, end=B, target_body_sha256=sha(target),
                  target_hex=target.hex(), caller=0x21fbc60, call_site=0x21fc01b,
                  calls=[dict(site=a,destination=b) for a,b in CALLS.items()],
                  observations=observations, compiler='rustc 1.95.0', records=records,
                  credited_fdes=0, credited_bytes=0, identity_gate_changed=False)
    payload = (json.dumps(result,indent=2, sort_keys=True)+'\n').encode()
    if args.write:
        (HERE/'records.json').write_bytes(payload)
    require((HERE/'records.json').read_bytes() == payload,'records drift')

if __name__ == '__main__':
    main()
