#!/usr/bin/env python3
"""MIT. Offline, digest-bound replay of bridge reader Expected data identity."""
import hashlib
import io
import json
import struct
import sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def normalized_equal(source, target, relocations):
    if len(source) != len(target):
        return False
    mask = set()
    for r in relocations:
        require(r['type'] in (2, 4, 9, 41, 42), 'unsupported relocation')
        require(r['offset'] not in mask, 'duplicate relocation offset')
        require(0 <= r['offset'] <= len(source)-4, 'relocation bounds')
        mask.update(range(r['offset'], r['offset']+4))
    return all(a == b for i, (a, b) in enumerate(zip(source, target)) if i not in mask)


class Target:
    def __init__(self, raw):
        self.raw = raw
        elf = ELFFile(io.BytesIO(raw))
        require(elf['e_machine'] == 'EM_X86_64' and elf.elfclass == 64 and elf.little_endian, 'ELF identity')
        self.sections = list(elf.iter_sections())
        self.relocations = {}
        for r in elf.get_section_by_name('.rela.dyn').iter_relocations():
            if r['r_info_type'] == 8:
                require(r['r_offset'] not in self.relocations, 'duplicate relocation')
                self.relocations[r['r_offset']] = r['r_addend']
        sys.path.insert(0, str(ROOT / 'tools'))
        from fde_extents import eh_frame_records
        self.fdes = {r['start']: r['end'] for r in eh_frame_records(raw)[1]}

    def read(self, address, length):
        require(length >= 0, 'negative read length')
        for s in self.sections:
            start, size = s['sh_addr'], s['sh_size']
            if s['sh_type'] != 'SHT_NOBITS' and start <= address and address + length <= start + size and start:
                off = s['sh_offset'] + address-start
                return self.raw[off:off+length]
        raise ValueError('unmapped or crossing read')

    def pointer(self, address):
        require(address in self.relocations, 'missing RELATIVE pointer')
        return self.relocations[address]

    def relative(self, start, offset):
        return start+offset+4+struct.unpack('<i', self.read(start+offset, 4))[0]


def expected_data(t, descriptor, vtable, expected_helper):
    ptr = t.pointer(descriptor)
    length = struct.unpack('<Q', t.read(descriptor+8, 8))[0]
    require(0 < length < 128, 'unexpected string length')
    text = t.read(ptr, length)
    require(text == b'struct RawSignatureTracker with 3 elements', 'target expectation string')
    header = struct.unpack('<QQQ', t.read(vtable, 24))
    require(header == (0, 16, 8), 'Expected vtable layout')
    require(vtable not in t.relocations, 'nontrivial drop')
    helper = t.pointer(vtable+24)
    require(t.fdes.get(helper) == helper+len(expected_helper), 'helper FDE extent')
    body = t.read(helper, len(expected_helper))
    require(body == expected_helper, 'Expected fmt helper bytes')
    return {'descriptor': descriptor, 'descriptor_hex': t.read(descriptor, 16).hex(),
            'string_pointer': ptr, 'string_length': length, 'string_hex': text.hex(),
            'vtable': vtable, 'vtable_hex': t.read(vtable, 32).hex(),
            'fmt_helper': helper, 'fmt_helper_hex': body.hex()}


def main():
    inputs = json.loads((PACKET/'inputs.json').read_text())
    for path, digest in inputs['files'].items():
        require(sha((ROOT/path).read_bytes()) == digest, 'input drift: '+path)
    raw = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(sha(raw) == inputs['target_sha256'], 'target digest')
    t = Target(raw)
    source = bytes.fromhex(inputs['source_body_hex'])
    require(sha(source) == inputs['source_body_sha256'], 'source snapshot digest')
    source_text = bytes.fromhex(inputs['source_expected_string_hex'])
    source_descriptor = bytes.fromhex(inputs['source_string_descriptor_hex'])
    require(struct.unpack('<QQ', source_descriptor) == (0, len(source_text)), 'source descriptor')
    require(inputs['source_string_relocation_type'] == 1, 'source absolute relocation')
    require(source_text == b'struct VoteTrackerInner with 3 elements', 'source expectation')
    helper = bytes.fromhex(inputs['helper_body_hex'])
    source_vtable = bytes.fromhex(inputs['source_vtable_hex'])
    require(struct.unpack('<QQQQ', source_vtable) == (0,16,8,0), 'source vtable layout')
    require(inputs['source_vtable_relocation'] == {'offset':24,'type':1,
            'symbol':inputs['helper_symbol'],'addend':0}, 'source vtable method relocation')
    baseline = json.loads((ROOT/'research/work-items/RE-002-node115-harness-rematch-01/census.json').read_text())
    baseline_by_start = {r['start']:r for r in baseline['records']}
    rows = []
    for candidate in inputs['candidates']:
        start, end = candidate['start'], candidate['end']
        require(t.fdes.get(start) == end, 'reader FDE extent')
        require(baseline_by_start[start]['source_body_sha256'] == inputs['source_body_sha256'], 'baseline source snapshot')
        body = t.read(start, end-start)
        require(normalized_equal(source, body, inputs['source_relocations']), 'reader normalized bytes')
        paths = []
        for data_off, vt_off, call_off in ((41,48,55), (353,360,373), (492,499,512)):
            require(body[data_off-3:data_off] == b'\x48\x8d\x15', 'descriptor LEA opcode')
            require(body[vt_off-3:vt_off] == b'\x48\x8d\x0d', 'vtable LEA opcode')
            require(body[call_off-1] == 0xe8, 'invalid_length call opcode')
            data = expected_data(t, t.relative(start,data_off), t.relative(start,vt_off), helper)
            data.update(descriptor_operand_offset=data_off, vtable_operand_offset=vt_off,
                        call_operand_offset=call_off, error_helper=t.relative(start,call_off),
                        source_string_equal=source_text == bytes.fromhex(data['string_hex']))
            require(any(ref[0]=='?' and ref[1]=='writable' and ref[2]==data['vtable']
                        for ref in baseline_by_start[start]['references']), 'baseline vtable already resolved or absent')
            paths.append(data)
        rows.append({'start':start,'end':end,'target_body_sha256':sha(body),
                     'raw_equal_bytes':sum(a==b for a,b in zip(source,body)),
                     'normalized_equal':True,'data_identity_match':False,'error_paths':paths})
    controls = []
    def rejects(label, callback):
        try:
            callback()
        except (ValueError, KeyError):
            controls.append(label)
        else:
            raise ValueError('control accepted: '+label)
    first=rows[0]; d=first['error_paths'][0]; start=first['start']
    rejects('truncated reader', lambda: require(normalized_equal(source,t.read(start,652),inputs['source_relocations']), 'extent'))
    changed=bytearray(t.read(start,653));changed[0]^=1
    rejects('unmasked instruction bit', lambda: require(normalized_equal(source,changed,inputs['source_relocations']), 'instruction'))
    rejects('shifted descriptor operand', lambda: expected_data(t,d['descriptor']+1,d['vtable'],helper))
    rejects('shifted vtable operand', lambda: expected_data(t,d['descriptor'],d['vtable']+8,helper))
    saved=t.relocations.pop(d['descriptor'])
    rejects('missing string relocation', lambda: expected_data(t,d['descriptor'],d['vtable'],helper))
    t.relocations[d['descriptor']]=saved+1
    rejects('wrong string pointer', lambda: expected_data(t,d['descriptor'],d['vtable'],helper))
    t.relocations[d['descriptor']]=saved
    method_slot=d['vtable']+24
    method=t.relocations[method_slot]
    t.relocations[method_slot]=method+1
    rejects('interior method pointer', lambda: expected_data(t,d['descriptor'],d['vtable'],helper))
    del t.relocations[method_slot]
    rejects('missing method relocation', lambda: expected_data(t,d['descriptor'],d['vtable'],helper))
    t.relocations[method_slot]=method
    rejects('wrong helper body', lambda: expected_data(t,d['descriptor'],d['vtable'],bytes([helper[0]^1])+helper[1:]))
    original_read=t.read
    def changed_length(address,length):
        if address==d['descriptor']+8 and length==8:return struct.pack('<Q',d['string_length']+1)
        return original_read(address,length)
    t.read=changed_length
    rejects('wrong string length', lambda: expected_data(t,d['descriptor'],d['vtable'],helper))
    t.read=original_read
    require(len(rows)==12 and all(not e['source_string_equal'] for r in rows for e in r['error_paths']), 'denominator')
    result={'target_sha256':inputs['target_sha256'],'summary':{'reader_extents':len(rows),
        'normalized_instruction_matches':len(rows),'data_identity_mismatches':len(rows),
        'error_paths_checked':sum(len(r['error_paths']) for r in rows),'negative_controls_rejected':len(controls),
        'resolved_vtable_reference_occurrences':36, 'unique_vtables_resolved':3, 'new_registered_windows':0},'controls':controls,'records':rows}
    encoded=json.dumps(result,indent=2)+'\n'
    if (PACKET/'results.json').exists():
        require(json.loads((PACKET/'results.json').read_text())==result,'saved result drift')
    else:
        (PACKET/'results.json').write_text(encoded)
    print(json.dumps(result['summary'],indent=2))


if __name__=='__main__':
    main()
