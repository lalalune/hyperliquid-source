#!/usr/bin/env python3
"""MIT. Address/extent join of pinned origin/main serialization windows and unwind records."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WI = HERE.parent
PACKETS = ['RE-005-node115-bincode-fork-unwind-records',
           'RE-005-node115-bincode-fork-container-unwind-records',
           'RE-005-node115-serialization-unwind-wave1',
           'RE-005-node115-serialization-unwind-wave2',
           'RE-005-node115-serialization-unwind-wave3']

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    for path, digest in json.loads((HERE / 'inputs.json').read_text()).items():
        if not (hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == digest):
            raise AssertionError('input pin ' + path)
    rev = json.loads((HERE / 'provenance.json').read_text())['origin_main_checked']
    hashes = {}
    def read(path):
        raw = subprocess.check_output(['git', 'show', rev + ':' + path], cwd=ROOT)
        hashes[path] = hashlib.sha256(raw).hexdigest()
        return json.loads(raw)
    filenames = subprocess.check_output(['git', 'ls-tree', '-r', '--name-only', rev,
                                         'research/byte-windows'], cwd=ROOT, text=True).splitlines()
    registry = []
    all_registered = {}
    for path in ['research/byte-windows.json'] + sorted(p for p in filenames if p.endswith('.json')):
        data = read(path)
        all_registered.update({r['start']: r for r in data['windows'] if r.get('target') == 'node115'})
        registry += [dict(r, registry_path=path) for r in data['windows']
                     if r.get('component') == 'serialization' and r.get('target') == 'node115' and not r.get('dependency')]
    if not (len({r['start'] for r in registry}) == len(registry)):
        raise AssertionError('duplicate registered starts')
    known = {}
    for index, packet in enumerate(PACKETS):
        data = read('research/work-items/' + packet + '/records.json')
        for row in data.get('rows', data.get('windows')):
            at = int(row['start'], 0)
            if not (at not in known):
                raise AssertionError('duplicate unwind source')
            known[at] = (index, packet, row)
    model = runpy.run_path(str(WI / 'RE-005-node115-serialization-unwind-wave1/verify.py'))
    target = model['Target']((ROOT / model['TARGET']).read_bytes())
    rows = []
    for reg in sorted(registry, key=lambda r: r['start']):
        start = reg['start']
        row = dict(start=hex(start), size=reg['end'] - start, registry_id=reg['id'],
                   registry_path=reg['registry_path'], source_evidence=reg['evidence'])
        if start not in known:
            row['gap'] = 'no recorded unwind comparison'
            rows.append(row)
            continue
        index, packet, source = known[start]
        t = model['target_record'](target, start)
        program = bytes.fromhex(source['program'])
        if index == 0:
            if not (program[:1] == b'\x00'):
                raise AssertionError()
            program = program[1:]  # old packet includes the FDE augmentation length
        pad = 0
        if (source.get('last_in_object') and len(program) == len(t['program']) + 4
                and program[-4:] == bytes(4)):
            program = program[:-4]; pad = 4
        cie = bytes.fromhex(source['cie'])
        if t['aug'] == 'zPLR':
            cie_equal = cie[:19] + cie[23:] == t['cie'][:19] + t['cie'][23:]
            personality = t['personality_slot'] == 0x64efa28
            lsda = bytes.fromhex(source['lsda'])
            lsda_pad = len(lsda) - len(t['lsda'])
            if index == 1:
                # The original container packet compares the complete compiler section,
                # including its trailing bytes, without a target-derived length claim.
                f = target.fdes[start]
                va = f['fde'] + 17 + struct.unpack_from('<i', f['program'], 1)[0]
                ex = target.secs['.gcc_except_table']
                off = ex['offset'] + va - ex['address']
                if not (ex['offset'] <= off <= ex['offset'] + ex['size'] - len(lsda)):
                    raise AssertionError()
                lsda_equal = target.data[off:off + len(lsda)] == lsda
                lsda_pad = 0
            else:
                lsda_equal = (0 <= lsda_pad <= 3 and lsda[:len(t['lsda'])] == t['lsda']
                              and lsda[len(t['lsda']):] == bytes(lsda_pad))
        else:
            cie_equal = cie == t['cie']; personality = t['personality_slot'] is None
            lsda_pad = 0
            lsda_equal = source.get('lsda') is None and t['lsda'] is None
        checks = dict(range=source['fde_range'] == source['size'] == t['range'] == row['size'],
                      cie=cie_equal, personality=personality, program=program == t['program'],
                      lsda=lsda_equal, header=target.table.get(start) == target.fdes[start]['fde'])
        row.update(record_packet=packet, checks=checks, augmentation=t['aug'],
                   program_padding_removed=pad, lsda_padding_removed=lsda_pad,
                   program_bytes=len(t['program']), lsda_bytes=len(t['lsda'] or b''))
        rows.append(row)
    outside = []
    for start in sorted(set(known) - {r['start'] for r in registry}):
        reg = all_registered.get(start)
        outside.append(dict(start=hex(start), record_packet=known[start][1],
                            current_registry_component=reg.get('component') if reg else None,
                            current_registry_dependency=reg.get('dependency') if reg else None,
                            current_registry_id=reg.get('id') if reg else None))
    result = dict(origin_main=rev, target_sha256=model['SHA256'], input_hashes=hashes,
                  scope='unique node115 serialization registry windows without dependency attribution',
                  registered=len(rows), records_in_five_packets=len(known),
                  records_outside_selected_scope=len(outside), outside_selected_scope=outside,
                  missing_records=[r['start'] for r in rows if 'gap' in r],
                  mismatches=[r['start'] for r in rows if 'checks' in r and not all(r['checks'].values())],
                  windows=rows)
    out = HERE / 'coverage-audit.json'
    if args.write:
        out.write_text(json.dumps(result, indent=2) + '\n')
    else:
        if not (json.loads(out.read_text()) == result):
            raise AssertionError('audit replay differs')
    if not (not result['missing_records'] and not result['mismatches']):
        raise AssertionError('remaining gaps recorded')
    print('AUDIT PASS',result['registered'],'registered first-party windows;',len(known),'stored records;',
          result['records_outside_selected_scope'],'outside scope; 0 missing, 0 metadata mismatches')
    print('LSDA present',sum(r['augmentation']=='zPLR' for r in rows),
          'program padding removed',sum(r['program_padding_removed'] for r in rows),
          'LSDA padding removed',sum(r['lsda_padding_removed'] for r in rows))

if __name__ == '__main__':
    main()
