#!/usr/bin/env python3
"""MIT. Offline EVM unwind comparison; never executes compiled or captured code."""
import hashlib
import json
import runpy
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
WI = ROOT / 'research/work-items'
U = runpy.run_path(str(WI / 'RE-005-node115-bincode-fork-unwind-records/verify.py'))
O = runpy.run_path(str(WI / 'RE-005-node115-bincode-fork-cross-cgu-reloc-placements/rebuild.py'))['Object']
sha = lambda b: hashlib.sha256(b).hexdigest()

def diff(a, b):
    return [i for i in range(max(len(a), len(b))) if a[i:i+1] != b[i:i+1]]

def normalized(b):
    # Only CIE backward pointer and initial_location; range/program preserved.
    return b[:4] + bytes(8) + b[12:]

def main():
    target = U['Target']((ROOT / U['TARGET']).read_bytes())
    dest = ROOT / 'work/w34'
    dest.mkdir(parents=True, exist_ok=True)
    source = 'src/node115-first-party-byte-census/src/lib.rs'
    args = ['rustc', '+1.95.0', '--edition=2021', '--crate-type=rlib',
            '--crate-name=node115_first_party_byte_census', '-C', 'opt-level=3',
            '-C', 'overflow-checks=yes', '--emit=obj', source, '-o', 'work/w34/census.o']
    version = subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip()
    if not (version == 'rustc 1.95.0 (59807616e 2026-04-14)'):
        raise AssertionError()
    subprocess.run(args, cwd=ROOT, check=True, capture_output=True)
    first = (dest / 'census.o').read_bytes()
    subprocess.run(args, cwd=ROOT, check=True, capture_output=True)
    if not (first == (dest / 'census.o').read_bytes()):
        raise AssertionError('two-build object drift')
    obj = O(first)
    frames = U['obj_frames'](obj)
    ei = next(i for i in range(len(obj.sh)) if obj.section_name(i) == '.eh_frame')
    eh = obj.section(ei)
    rel = {r[0]: r for r in obj.rel[ei]}
    raw = {}
    pos = 0
    while pos < len(eh):
        size, cid = struct.unpack_from('<II', eh, pos)
        if not size:
            break
        end = pos + 4 + size
        if cid:
            r = rel[pos+8]
            sym = obj.syms[r[3]]
            raw[sym[2]] = (pos, eh[pos:end], r)
        pos = end
    registry = json.loads((ROOT / 'research/byte-windows/fp-evm.json').read_text())['windows']
    rows = []
    for kind, starts in [('rmp', [0x22dc290, 0x44458a0, 0x5ae3fc0]),
                         ('json', [0x22dde20, 0x4445960])]:
        hits = [(name, idx, size) for name, typ, idx, value, size in obj.syms
                if typ == 2 and 'evm_tx_type' in name and 'visit_str_'+kind in name and value == 0]
        if not (len(hits) == 1):
            raise AssertionError(hits)
        name, idx, size = hits[0]
        body = obj.section(idx)
        if not (len(body) == size):
            raise AssertionError()
        f = frames[idx]
        off, rb, frel = raw[idx]
        if not (f['offset'] == 0):
            raise AssertionError()
        if not (f['cie'][9:12] == b'zR\0'):
            raise AssertionError('only personality-free zR CIE supported')
        if not (f['cie'][16] == 0x1b):
            raise AssertionError('pcrel sdata4 encoding')
        if not (f['program'][0] == 0):
            raise AssertionError('no FDE augmentation')
        masks = set()
        relocations = []
        for at, typ, addend, sym in obj.rel[idx]:
            if not (typ in (2, 4, 9, 41, 42)):
                raise AssertionError(('unsupported relocation', typ))
            if not (at >= 0 and at+4 <= len(body)):
                raise AssertionError()
            masks.update(range(at, at+4))
            relocations.append(dict(offset=at, type=typ, addend=addend, symbol=obj.syms[sym][0], symbol_section=obj.section_name(obj.syms[sym][2]), symbol_value=obj.syms[sym][3]))
        for start in starts:
            window = next(w for w in registry if w['start'] == start)
            tf = target.fdes[start]
            tb = target.body(start, size)
            if not (window['component'] == 'evm' and window['end'] == start + size):
                raise AssertionError()
            if not (sha(tb) == window['target_body_sha256']):
                raise AssertionError()
            if not (f['range'] == size == tf['range']):
                raise AssertionError()
            body_diff = diff(body, tb)
            if not (not (set(body_diff)-masks)):
                raise AssertionError()
            sec = target.secs['.eh_frame']
            fileoff = sec['offset'] + tf['fde'] - sec['address']
            n = struct.unpack_from('<I', target.data, fileoff)[0] + 4
            tr = target.data[fileoff:fileoff+n]
            tc = target.cies[tf['cie']]
            if not (f['cie'] == tc):
                raise AssertionError()
            if not (f['program'] == tf['program']):
                raise AssertionError()
            if not (normalized(rb) == normalized(tr)):
                raise AssertionError()
            if not (target.table[start] == tf['fde']):
                raise AssertionError()
            # Controls preserve address masks but change retained semantics.
            mutated = bytearray(rb); mutated[-1] ^= 1
            if not (normalized(mutated) != normalized(tr)):
                raise AssertionError()
            mutated = bytearray(rb); mutated[12] ^= 1
            if not (normalized(mutated) != normalized(tr)):
                raise AssertionError()
            if not (normalized(rb[:-1]) != normalized(tr)):
                raise AssertionError()
            altered_body = bytearray(body); unmasked = next(i for i in range(size) if i not in masks)
            altered_body[unmasked] ^= 1
            if not (set(diff(altered_body, tb))-masks):
                raise AssertionError()
            rows.append(dict(id=window['id'], component='evm', start=hex(start), end=hex(start+size),
                symbol=name, object_section=obj.section_name(idx), object_sha256=sha(first),
                body=dict(size=size, target_sha256=sha(tb), compiled_sha256=sha(body), target_hex=tb.hex(), compiled_hex=body.hex(),
                          raw_difference_offsets=body_diff, normalized_difference_offsets=[],
                          relocations=relocations, mask_offsets=sorted(masks)),
                fde=dict(target_va=hex(tf['fde']), target_file_offset=hex(fileoff),
                         object_section_offset=hex(off), object_start_relocation=list(frel[:3])+[obj.syms[frel[3]][0]],
                         range=size, target_hex=tr.hex(), compiled_hex=rb.hex(),
                         raw_difference_offsets=diff(rb,tr), normalized_difference_offsets=[], mask_offsets=list(range(4,12)),
                         augmentation_program_padding_hex=f['program'].hex()),
                cie=dict(target_va=hex(tf['cie']), object_section_offset=hex(off+4-struct.unpack_from('<I',rb,4)[0]), target_hex=tc.hex(), compiled_hex=f['cie'].hex(),
                         raw_difference_offsets=[], personality=None, lsda=None),
                eh_frame_hdr_binding=True, controls_rejected=4))
    inputs = [ROOT/source, *sorted((ROOT/source).parent.glob('*.rs')),
              WI/'RE-005-node115-bincode-fork-unwind-records/verify.py',
              WI/'RE-005-node115-bincode-fork-cross-cgu-reloc-placements/rebuild.py',
              ROOT/'research/byte-windows/fp-evm.json', ROOT/'tools/elf_index.py']
    result = dict(schema_version=1, target=U['TARGET'], target_sha256=U['SHA256'], component='evm',
                  compiler=version, compiler_command=args, two_builds_identical=True,
                  python=sys.version.split()[0], binutils=subprocess.check_output(['readelf','--version'],text=True).splitlines()[0],
                  input_sha256={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in inputs},
                  summary=dict(functions=5, code_bytes=sum(r['body']['size'] for r in rows),
                    fde_bytes=sum(len(bytes.fromhex(r['fde']['target_hex'])) for r in rows),
                    raw_equal_fdes=sum(not r['fde']['raw_difference_offsets'] for r in rows),
                    normalized_equal_fdes=5, raw_equal_cies=5, lsda_records=0, controls_rejected=20),
                  records=rows)
    path = HERE/'measurements.json'
    if '--write' in sys.argv:
        path.write_text(json.dumps(result,indent=2)+'\n')
    else:
        if not (json.loads(path.read_text()) == result):
            raise AssertionError('measurement drift')
    print(json.dumps(result['summary'],sort_keys=True))
    print('PASS: two fresh builds, digest/body/FDE/CIE/header bindings, 20 corruption controls')

if __name__ == '__main__':
    main()
