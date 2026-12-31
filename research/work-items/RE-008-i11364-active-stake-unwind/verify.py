"""Static #115 active stake unwind comparison; MIT. No captured ELF execution."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as u

CASES = [('current-stakes', 'project', 0x4224130, 'padding'),
         ('active-signer-filter', 'selected', 0x42302d0, 'equal')]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def serial(value):
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {str(k): serial(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [serial(v) for v in value]
    return value


def hdr_entry(target, va, fde):
    sec = target.secs['.eh_frame_hdr']
    data = target.data[sec['offset']:sec['offset'] + sec['size']]
    u.require(data[:4] == bytes.fromhex('011b033b'), 'header encodings')
    pointer, count = struct.unpack_from('<iI', data, 4)
    u.require(sec['address'] + 4 + pointer == target.secs['.eh_frame']['address'], 'header frame pointer')
    rows = [(n, a + sec['address'], b + sec['address']) for n, (a, b) in
            enumerate(struct.iter_unpack('<ii', data[12:12 + 8 * count])) if a + sec['address'] == va]
    u.require(len(rows) == 1 and rows[0][2] == fde, 'header FDE binding')
    n = rows[0][0]
    return dict(index=n, field_va=sec['address'] + 12 + 8*n, raw=data[12+8*n:20+8*n])


def validate(have, want, expected):
    u.require(u.cause(have, want) == expected, 'unwind result changed')
    if expected == 'padding':
        u.require(u.differences(have, want) == ['cfa'] and
                  have['cfa'] == want['cfa'] + bytes(4), 'extra four nops')


def controls(have, want, expected):
    def rejected(changed):
        try:
            validate(changed, want, expected)
        except ValueError:
            return
        raise ValueError('accepted corruption')

    # Detect every altered semantic byte, including CFI padding, without trimming it.
    count = 0
    for field in u.FIELDS:
        if isinstance(have[field], bytes):
            for i in range(len(have[field])):
                changed = copy.deepcopy(have)
                data = bytearray(changed[field]); data[i] ^= 1; changed[field] = bytes(data)
                rejected(changed)
                count += 1
            changed = copy.deepcopy(have); changed[field] = changed[field][:-1]
            rejected(changed)
            count += 1
    for field, value in [('range', have['range'] + 1), ('personality', 'wrong_personality'),
                         ('types', ('wrong_type',))]:
        changed = copy.deepcopy(have); changed[field] = value
        rejected(changed)
        count += 1
    return count


def measure(target, case, path):
    packet, symbol, va, expected = case
    source = ROOT / f'research/work-items/RE-008-i3928-{packet}-115'
    spec = importlib.util.spec_from_file_location('body_verifier', source / 'verify.py')
    verifier = importlib.util.module_from_spec(spec); spec.loader.exec_module(verifier)
    verifier.build(path)
    archive = path / 'libprobe.rlib'
    found = []
    for member in subprocess.check_output(['ar', 't', archive], text=True).splitlines():
        if not member.endswith('.o'):
            continue
        data = subprocess.check_output(['ar', 'p', archive, member])
        obj = u.Object(data)
        for names, section, offset, size in obj.functions():
            if symbol not in names:
                continue
            have, want = obj.frame(section, offset), target.frame(va)
            body, _ = obj.body(section, offset, size)
            # Reuse the strict body comparator: symbols and target destinations, not masks alone.
            import io
            from elftools.elf.elffile import ELFFile
            code, fields = verifier.extract(ELFFile(io.BytesIO(data)), '.text.' + symbol)
            binding = verifier.check(va, code, fields, target.body(va, want['range']), verifier.FIELDS)
            u.require(u.cause(have, want) == expected, 'unwind result changed')
            if expected == 'padding':
                u.require(u.differences(have, want) == ['cfa'] and
                          have['cfa'] == want['cfa'] + bytes(4), 'extra four nops')
            frame_sec, pos, end, (cie_blob, cie), cie_at = obj._sites[section, offset]
            u.require(expected != 'padding' or list(obj.frame_places())[-1] == (section, offset),
                      'padding is not final object FDE')
            raw = obj.section(frame_sec)[pos:end]
            personality_reference = None
            if have['personality'] is not None:
                slots = [i for i in range(len(obj.sh))
                         if obj.section_name(i) == '.data.DW.ref.rust_eh_personality']
                u.require(len(slots) == 1, 'unique personality slot')
                slot = slots[0]
                rels = obj.relocations(slot)
                u.require(obj.section(slot) == bytes(8) and list(rels) == [0], 'personality slot bytes')
                kind, index, addend = rels[0]
                name = obj.symbol(index)
                u.require((kind, name, addend) == (1, 'rust_eh_personality', 0), 'personality referent')
                personality_reference = dict(kind=kind, symbol=name, addend=addend)
            for start, length, landing, action in have['sites'] or []:
                u.require(start + length <= size and (landing == 0 or landing < size), 'call-site extent')
            lsda_section = None
            if have['lsda'] is not None:
                table, at = obj.place(obj.relocations(frame_sec)[pos + 17])
                lsda_section = obj.section(table)[at:]
                native = target.data[target._offset('.gcc_except_table', want['lsda_va']):][:len(lsda_section)]
                u.require(lsda_section == native, 'complete LSDA section differs')
            found.append(dict(packet=str(source.relative_to(ROOT)), symbol=symbol, target_va=va,
                              object_sha256=digest(data), object_member=member,
                              object_fde_offset=pos, object_fde=raw, target_fde=target._record_bytes(want['fde']),
                              object_cie=cie_blob, target_cie=target._record_bytes(want['cie_va']),
                              object_is_final_fde=list(obj.frame_places())[-1] == (section, offset),
                              compiled=have, target=want, result=expected, differing_fields=u.differences(have, want),
                              complete_lsda=lsda_section, personality_reference=personality_reference, header=hdr_entry(target, va, want['fde']),
                              body=binding, rejected_controls=controls(have, want, expected)))
    u.require(len(found) == 1, 'unique compiled symbol')
    return serial(found[0])


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--rebuild', action='store_true', required=True)
    ap.add_argument('--write', action='store_true'); args = ap.parse_args()
    target = u.load_target()
    rows = []
    with tempfile.TemporaryDirectory(dir=ROOT / 'work', prefix='active-stake-unwind-') as tmp:
        for i, case in enumerate(CASES):
            runs = []
            for run in range(2):
                path = Path(tmp) / f'{i}-{run}'; path.mkdir()
                runs.append(measure(target, case, path))
            u.require(runs[0] == runs[1], 'two-build disagreement')
            rows.append(runs[0])
            print(case[0], case[3], 'two builds identical;', rows[-1]['rejected_controls'], 'controls rejected')
    inputs = [ROOT / 'tools/unwind_compare_115.py', ROOT / 'tools/fde_extents.py', ROOT / 'tools/elf_index.py']
    for packet, *_ in CASES:
        p = ROOT / f'research/work-items/RE-008-i3928-{packet}-115'
        inputs.extend(p.glob('*.rs')); inputs.append(p / 'verify.py')
    inputs.extend([ROOT / 'src/node115-base/src/l1_map.rs',
                   ROOT / 'research/work-items/RE-012-node115-home-node-gate/model/l1/src/lib.rs'])
    result = dict(target_sha256=u.SHA256, rustc=subprocess.check_output(['rustc','+1.95.0','-Vv'],text=True),
                  inputs={str(p.relative_to(ROOT)):digest(p.read_bytes()) for p in sorted(set(inputs))}, records=rows)
    out = HERE / 'records.json'
    if args.write:
        out.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    u.require(json.loads(out.read_text()) == result, 'committed records differ')
    print('PASS: 2 unwind comparisons; 0 new code windows; identity unchanged')


if __name__ == '__main__':
    main()
