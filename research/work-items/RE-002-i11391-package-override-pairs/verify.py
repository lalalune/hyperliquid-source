#!/usr/bin/env python3
"""Replay RE-002-i11391-package-override-pairs from the committed files and the pinned #115 binary.

    python3 verify.py [--rebuild-root DIR]

1. bodies.bin digest; every recorded body is present.
2. Every distinct compiled body is compared again with every complete #115 .text FDE of its length
   (tools/byte_progress.compare, its own relocation fields masked); the recorded qualified sets must match.
3. The claims of the README, asserted on the recorded per-crate body sets:
   a. tokio-only overrides leave the 40 hl_tcell_bin bodies byte-identical to their control;
   b. an hl_tcell_bin override gives exactly the bodies of the global build with that value;
   c. the opt-level 3 sweep of the 20-future harness: 68 B at 1-2 units, 346/355 B at 3-4, 379/388 B at 5-256;
   d. with 80/160/320 future types the 4-, 16-, 32- and 64-unit builds give identical bodies and no 346 B form,
      and 1-9 future types give the 379 B form at 4 units;
   e. inline-threshold 180/120 and opt-level "s" give bodies that match no #115 FDE; opt-level 1/2 and
      inline-threshold 225 give one 230 B body set; one of its #115 FDEs (0x1470340) is also reproduced by
      the opt-level 3, 16-unit body of RE-002-i3929-dep-coverage-wave2.
4. Mutation control: one flipped non-relocation byte of a qualified body is rejected.
5. inline-pairs.json (requests harness) recorded claims.
6. With --rebuild-root, pkg_override.py --compare checks an independent build set. MANIFEST.sha256.
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
import unwind_compare_115 as u  # noqa: E402


def require(ok, msg):
    if not ok:
        raise SystemExit('FAILED: ' + msg)


def main(argv):
    doc = json.loads((HERE / 'variants.json').read_text())
    blob = (HERE / 'bodies.bin').read_bytes()
    require(hashlib.sha256(blob).hexdigest() == doc['bodies_bin_sha256'], 'bodies.bin digest')
    V, D = doc['variants'], doc['distinct_bodies']
    for v in V.values():
        for r in v['bodies']:
            require(r['body_sha256'] in D, 'recorded body missing')

    # 2. re-derive every qualified set from the pinned binary
    img = u.load_target()
    require(doc['target_sha256'] == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'target')
    by_len = {}
    for s, f in img.fdes.items():
        by_len.setdefault(f['end'] - s, []).append(s)
    body = {h: blob[d['offset']:d['offset'] + d['length']] for h, d in D.items()}
    for h, b in body.items():
        require(hashlib.sha256(b).hexdigest() == h, 'distinct body digest')
    qual = {h: sorted(s for s in by_len.get(len(b), [])
                      if compare(b, img.body(s, len(b)), D[h]['relocations'])['relocation_qualified'])
            for h, b in body.items()}
    for v in V.values():
        for r in v['bodies']:
            require([hex(s) for s in qual[r['body_sha256']]] == r['qualified_115'], 'qualified set ' + r['symbol'])
    print(f'{len(V)} variants, {len(D)} distinct bodies: every #115 qualification re-derived')

    def bin_set(v): return V[v]['body_set_sha256_by_crate']['hl_tcell_bin']
    def bin_shapes(v): return V[v]['shapes_by_crate']['hl_tcell_bin']
    def bin_q(v): return {a for r in V[v]['bodies'] if r['module_crate'] == 'hl_tcell_bin' for a in r['qualified_115']}
    for v in V.values():  # every spawned-future instantiation sits in a module of the spawning crate
        require(set(v['module_crates_holding_dealloc']) == {'hl_tcell_bin', 'tokio'}
                and v['module_crates_holding_dealloc']['tokio'] == 1, 'dealloc module crates')

    # 3a / 3b
    for var, ctl in (('g4-tokio16', 'g4'), ('g16-tokio4', 'g16'), ('g16-tokio1', 'g16'), ('g4-deps16', 'g4'),
                     ('g4-tokio-o2', 'g4'), ('g16-bin4', 'g4'), ('g4-bin16', 'g16'), ('g16-bin1', 'g1'),
                     ('g16-bin-o2', 'g4-bin-o2'), ('g1-bin-o2', 'g1')):
        require(bin_set(var) == bin_set(ctl), f'{var} != {ctl}')
    require(bin_set('g4') != bin_set('g16') != bin_set('g1'), 'controls differ')
    print('package overrides: tokio-only overrides change no spawning-crate body; spawning-crate overrides follow '
          'its own value')
    # 3c
    for n in (1, 2):
        require(bin_shapes(f'g{n}') == {'68': 40}, f'g{n}')
    for n in (3, 4):
        require(bin_shapes(f'g{n}') == {'346+box-call': 38, '355+box-call': 2} and len(bin_q(f'g{n}')) == 16, f'g{n}')
    for n in (5, 6, 8, 12, 16, 24, 32, 64, 128, 256):
        require(bin_shapes(f'g{n}') == {'379': 38, '388': 2} and bin_set(f'g{n}') == bin_set('g16'), f'g{n}')
    require(len({a for r in V['g16']['bodies'] if r['shape'] == '379' for a in r['qualified_115']}) == 38, '379 x38')
    # 3d
    require(bin_set('g4-x60') == bin_set('g16-x60') and bin_set('g16-x300') == bin_set('g32-x300') == bin_set('g64-x300'),
            'content: unit count does not change the bodies')
    for v in ('g4-x60', 'g16-x60', 'g16-x140', 'g16-x300'):
        require(not any(s.startswith('346') for s in bin_shapes(v)), v + ' has no 346 form')
        q = {r['shape']: set() for r in V[v]['bodies']}
        for r in V[v]['bodies']:
            q[r['shape']].update(r['qualified_115'])
        require(len(q['370']) == 8 and len(q['373']) == 6 and len(q['379']) == 38, v + ' 370/373/379 #115 FDEs')
    for v in ('g4-k5', 'g8-k5', 'g16-k5'):
        require(bin_shapes(v) == {'379': 8, '388': 2} and bin_set(v) == bin_set('g16-k5'), v)
    require(bin_set('g1-x60') == bin_set('g2-x60') and bin_shapes('g1-x60') == {'68': 160}, 'x60 at 1-2 units')
    print('content: 346/355 B only at 3-4 units with the 20-future harness; 4 units with 5 or 80 future types give '
          'the 16-unit bodies; 370/373 B #115 forms appear at 4-64 units with 80+ future types')
    # 3e
    for v in ('g16-it180', 'g4-it180', 'g16-it120', 'g16-x60-it180', 'g4-bin-os'):
        require(not bin_q(v), v + ' matches a #115 FDE')
    require(bin_set('g16-it180') == bin_set('g4-bin-os'), 'inline-threshold 180 equals opt-level s here')
    require(bin_set('g4-bin-o2') == bin_set('g4-bin-o1') == bin_set('g16-it225'), '230 B set')
    q230 = bin_q('g4-bin-o2')
    require(len(q230) == 6 and '0x1470340' in q230, '230 B #115 FDEs')
    w2 = ROOT / 'research/work-items/RE-002-i3929-dep-coverage-wave2'
    c = json.loads((w2 / 'census.json').read_text())
    require('opt-level=3' in c['profile'] and 'lane_a_thinlto' in c['profile'], 'wave2 profile')
    rec = next(r for r in c['records'] if r['start'] == 0x1470340)
    require(rec['lane'] == 'lane_a_thinlto', 'wave2 lane')
    wb = (w2 / 'bodies.bin').read_bytes()[rec['source_offset']:rec['source_offset'] + rec['source_body_len']]
    require(hashlib.sha256(wb).hexdigest() == rec['source_body_sha256'], 'wave2 body digest')
    require(compare(wb, img.body(0x1470340, 230), rec['relocations'])['relocation_qualified'], 'wave2 body at 0x1470340')
    print(f'230 B: opt-level 1/2 or inline-threshold 225 bodies match {len(q230)} #115 FDEs; the opt-level 3 '
          'wave2 body also matches 0x1470340, so the form does not identify an opt-level')

    # 4. mutation control
    r = next(r for r in V['g4']['bodies'] if '0x15e3820' in r['qualified_115'])
    b, rel = bytearray(body[r['body_sha256']]), D[r['body_sha256']]['relocations']
    masked = {o + k for x in rel for o in [x['offset']] for k in range(x['width'])}
    k = next(i for i in range(len(b)) if i not in masked and i > 8)
    b[k] ^= 1
    require(not compare(bytes(b), img.body(0x15e3820, 346), rel)['relocation_qualified'], 'mutation control')
    print(f'mutation control: byte {k} flipped, 0x15e3820 rejected')

    # 5. requests harness inline-threshold pairs
    ip = json.loads((HERE / 'inline-pairs.json').read_text())['variants']
    base = ip['base']
    require(base['records_reproduced'] == 229, 'base 229 records')
    for v in ('it180', 'it225', 'it300'):
        require(ip[v]['records_reproduced'] < base['records_reproduced'], v + ' loses records')
        require(ip[v]['fdes_matched_by_base_only'] > ip[v]['fdes_matched_by_variant_only'], v + ' base-only dominate')
    require(all(x['corrupted_first_byte_reproduced'] == 0 for x in ip.values()), 'corruption control')
    print('requests harness:', {v: (x['records_reproduced'], x['fdes_matched']) for v, x in ip.items()})

    if '--rebuild-root' in argv:
        root2 = argv[argv.index('--rebuild-root') + 1]
        r = subprocess.run([sys.executable, '-B', str(HERE / 'pkg_override.py'), '--compare', root2])
        require(r.returncode == 0, 'independent rebuild')
    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'bodies.bin', 'inline-pairs.json', 'inline_build.sh', 'inline_compare.py', 'offline.log', 'pkg_override.py', 'variants.json', 'verify.py']
    for line in (HERE / 'MANIFEST.sha256').read_text().splitlines():
        h, name = line.split(maxsplit=1)
        require(hashlib.sha256((HERE / name).read_bytes()).hexdigest() == h, 'manifest ' + name)
    print('MANIFEST.sha256 OK')


if __name__ == '__main__':
    main(sys.argv[1:])
