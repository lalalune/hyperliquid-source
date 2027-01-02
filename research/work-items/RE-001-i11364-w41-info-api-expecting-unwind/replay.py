#!/usr/bin/env python3
"""MIT. Fresh offline build and bounded info-api unwind comparison; never runs target."""
import hashlib
import json
import runpy
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WI = ROOT / 'research/work-items'
CENSUS = WI / 'RE-001-node115-first-party-byte-census/census.py'
UNWIND = WI / 'RE-005-node115-bincode-fork-unwind-records/verify.py'
OBJECT = WI / 'RE-005-node115-bincode-fork-cross-cgu-reloc-placements/rebuild.py'
sha = lambda b: hashlib.sha256(b).hexdigest()

def normalize(raw):
    # Only the CIE back-reference and relocated initial PC; range/program untouched.
    return raw[:4] + bytes(8) + raw[12:]

def differences(a, b):
    return [i for i in range(max(len(a), len(b))) if a[i:i+1] != b[i:i+1]]

def main():
    census, uw, objmod = (runpy.run_path(str(p)) for p in (CENSUS, UNWIND, OBJECT))
    data = (ROOT / uw['TARGET']).read_bytes()
    target = uw['Target'](data)
    specs = [s for s in census['load_all_specs']() if s[2] == 'info-api' and s[-1] is not None]
    if not (len(specs) == 41):
        raise AssertionError()
    registry = json.loads((ROOT / 'research/byte-windows/fp-info-api.json').read_text())['windows']
    version = subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip()
    if not (version == 'rustc 1.95.0 (59807616e 2026-04-14)'):
        raise AssertionError()
    flags = census['RUSTC_FLAGS']
    with tempfile.TemporaryDirectory(prefix='.replay-', dir=HERE) as temp:
        output = Path(temp) / 'fresh.o'
        subprocess.run(['rustc', '+1.95.0', *flags, '-o', str(output), str(ROOT / census['CRATE_SRC_REL'])], check=True, cwd=ROOT)
        obj = objmod['Object'](output.read_bytes())
    frames = uw['obj_frames'](obj)
    eidx = next(i for i in range(len(obj.sh)) if obj.section_name(i) == '.eh_frame')
    eh = obj.section(eidx)
    rels = {r[0]: r for r in obj.rel[eidx]}
    full_frames = {}
    pos = 0
    while pos < len(eh):
        size, cid = struct.unpack_from('<II', eh, pos)
        if not size:
            break
        if cid:
            rel = rels[pos + 8]
            index = obj.syms[rel[3]][2]
            full_frames[index] = (pos, eh[pos:pos + size + 4])
        pos += size + 4
    sec = target.secs['.eh_frame']
    rows = []
    for tokens, _, component, label, starts, _, literal in specs:
        hits = [s for s in obj.syms if s[1] == 2 and s[2] and all(t in s[0] for t in tokens)]
        if not (len(hits) == 1):
            raise AssertionError()
        name, _, idx, value, size = hits[0]
        if not (value == 0 and size == 25):
            raise AssertionError()
        body = obj.section(idx)
        frame = frames[idx]
        if not (frame['offset'] == 0 and frame['range'] == size):
            raise AssertionError()
        if not (frame['cie'][8:12] == b'\x01zR\x00'):
            raise AssertionError('only zR/no LSDA/no personality in scope')
        for start in starts:
            reg = [r for r in registry if r['start'] == start and r['end'] == start + size]
            if not (len(reg) == 1 and reg[0]['component'] == component):
                raise AssertionError()
            bound = uw['bind'](obj, idx, name, start, target, 'info-api-expecting')
            original = target.body(start, size)
            census['verify_expecting_rodata_target'](data, list(target.secs.values()), start, original, literal)
            # Validate the rebuilt relocation refers to the same exact string too.
            if not (len(obj.rel[idx]) == 1):
                raise AssertionError()
            off, kind, add, sym = obj.rel[idx][0]
            if not (kind == 2 and add == -4):
                raise AssertionError((off, kind, add))
            if not (0 <= off <= size - 4):
                raise AssertionError()
            _, _, stridx, strvalue, _ = obj.syms[sym]
            if not (obj.section(stridx)[strvalue:strvalue + len(literal)] == literal.encode()):
                raise AssertionError()
            tf = target.fdes[start]
            if not (tf['range'] == size and target.table[start] == tf['fde']):
                raise AssertionError()
            fileoff = sec['offset'] + tf['fde'] - sec['address']
            n = struct.unpack_from('<I', data, fileoff)[0] + 4
            raw_target = data[fileoff:fileoff+n]
            object_offset, raw_source = full_frames[idx]
            cie_target = target.cies[tf['cie']]
            if not (normalize(raw_target) == normalize(raw_source)):
                raise AssertionError()
            if not (cie_target == frame['cie']):
                raise AssertionError()
            if not (tf['program'] == frame['program']):
                raise AssertionError()
            rejected = []
            for description, at in [('range +1 bit', 12), ('CFI/padding bit', len(raw_source)-1)]:
                bad = bytearray(raw_source); bad[at] ^= 1
                if not (normalize(bad) != normalize(raw_target)):
                    raise AssertionError()
                rejected.append(description)
            if not (normalize(raw_source[:-1]) != normalize(raw_target)):
                raise AssertionError()
            rejected.append('truncated record')
            rows.append(dict(registry_id=reg[0]['id'], label=label, start=hex(start), end=hex(start+size),
                symbol=name, code_bytes=size, code_target_hex=original.hex(), code_source_hex=body.hex(),
                code_raw_difference_offsets=differences(original, body), code_mask=[off, off+4],
                code_normalized_equal=True, literal=literal, relocation=dict(offset=off, kind=kind, addend=add),
                target_fde_va=hex(tf['fde']), target_fde_file_offset=fileoff,
                source_fde_section_offset=object_offset, target_cie_va=hex(tf['cie']),
                target_fde_hex=raw_target.hex(), source_fde_hex=raw_source.hex(),
                fde_raw_difference_offsets=differences(raw_target, raw_source),
                fde_normalized_equal=True, target_cie_hex=cie_target.hex(), source_cie_hex=frame['cie'].hex(),
                cie_raw_equal=True, program_hex=tf['program'].hex(), range=size,
                lsda=None, personality=None, eh_frame_hdr_binding=True, rejected_controls=rejected))
    inputs = [CENSUS, CENSUS.with_name('wave3_specs.json'), UNWIND, OBJECT, ROOT / 'provenance/artifacts.json', ROOT / 'tools/elf_index.py', ROOT / 'tools/byte_progress.py',
              ROOT / 'tools/fde_extents.py', ROOT / 'research/work-items/RE-002-node115-std-census/census.py',
              ROOT / 'research/byte-windows/fp-info-api.json',
              ROOT / census['CRATE_SRC_REL'], *(ROOT / p for p in census['CRATE_SUBMODULES_REL'])]
    doc = dict(task='RE-001 / #11364 / #3929', component='info-api', target_sha256=uw['SHA256'],
        compiler=version, flags=flags, python=sys.version.split()[0],
        inputs={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in inputs},
        fde_mask_offsets=list(range(4,12)), records=rows,
        summary=dict(functions=len(rows), code_bytes=sum(r['code_bytes'] for r in rows),
            fde_bytes=sum(len(bytes.fromhex(r['target_fde_hex'])) for r in rows),
            raw_equal_fdes=sum(not r['fde_raw_difference_offsets'] for r in rows),
            normalized_equal_fdes=len(rows), raw_equal_cies=len(rows), lsda_records=0,
            rejected_controls=sum(len(r['rejected_controls']) for r in rows)))
    destination = HERE / 'measurements.json'
    if '--write' in sys.argv:
        destination.write_text(json.dumps(doc, indent=2)+'\n')
    else:
        if not (json.loads(destination.read_text()) == doc):
            raise AssertionError('fresh build differs from measurements')
    print(json.dumps(doc['summary'], sort_keys=True))

if __name__ == '__main__':
    main()
