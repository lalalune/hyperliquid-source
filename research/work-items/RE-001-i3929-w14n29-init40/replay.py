#!/usr/bin/env python3
"""Static, no-argument #115 finding replay; no captured code execution."""
import copy
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

def sha(data):
    return hashlib.sha256(data).hexdigest()

def rejected(action):
    try:
        action()
    except AssertionError:
        return
    raise AssertionError('negative control was accepted')

def check_body(body, record):
    assert len(body) == record['end'] - record['start'] == 22
    assert sha(body) == record['sha256']
    assert body.hex() == record['hex']
    decoded = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(body, record['start']))
    assert sum(i.size for i in decoded) == len(body)
    assert [[i.mnemonic, i.op_str] for i in decoded] == record['instructions']

def no_overlap(rows, start, end, owner=None):
    hits = [w for w in rows if w['target'] == 'node115'
            and w['start'] < end and start < w['end']]
    assert [w['id'] for w in hits] == ([] if owner is None else [owner])

def main():
    for line in (HERE / 'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
        digest, name = line.split('  ', 1)
        assert sha((HERE / name).read_bytes()) == digest, name
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    assert sha(data) == TARGET
    rejected(lambda: assert_identity(data[:-1]))
    elf = ELFFile(io.BytesIO(data))
    assert elf['e_machine'] == 'EM_X86_64' and elf.elfclass == 64
    section = elf.get_section_by_name('.text')
    text, base = section.data(), section['sh_addr']
    assert section['sh_flags'] & 4
    def body(start, end):
        assert base <= start < end <= base + len(text)
        return text[start-base:end-base]
    record = json.loads((HERE / 'function.json').read_text(encoding="utf-8"))
    start, end = record['start'], record['end']
    assert record['file_offset'] == start-base+section['sh_offset']
    code = body(start, end)
    check_body(code, record)
    for i in range(len(code)):
        mutant = bytearray(code); mutant[i] ^= 1
        rejected(lambda: check_body(bytes(mutant), record))
    rejected(lambda: check_body(code[:-1], record))
    rejected(lambda: check_body(code + b'\xcc', record))

    # Parse actual CFI records, independent of the ignored index or comment seeds.
    wanted = {start: end, 0x5c47e7f: 0x5c47f6d, 0x5c47f6d: 0x5c4805b}
    found = []
    for entry in elf.get_dwarf_info().EH_CFI_entries():
        if isinstance(entry, FDE) and entry['initial_location'] in wanted:
            s = entry['initial_location']; e = s + entry['address_range']
            assert wanted[s] == e
            found.append(s)
    assert sorted(found) == sorted(wanted)
    wrong = dict(record, end=end+1)
    rejected(lambda: check_body(code, wrong))

    rows = byte_progress.load_registry(ROOT)['windows']
    no_overlap(rows, start, end)
    intrusion = {'id': 'control', 'target': 'node115', 'start': end-1, 'end': end+1}
    rejected(lambda: no_overlap(rows + [intrusion], start, end))
    # A focused retained ownership lead is open, not an established source name.
    owner_path = ROOT / 'research/work-items/RE-001-node115-foundation-owner-evidence/functions.tsv'
    owner = [line.split('\t') for line in owner_path.read_text(encoding="utf-8").splitlines()
             if line.startswith('0x452bb30\t')]
    assert len(owner) == 1 and owner[0][1:5] == ['0x452bb46', 'open', '?', '-']

    # Direct E8 candidates are a negative xref result, not evidence of no callers.
    calls = [base+i for i in range(len(text)-4) if text[i] == 0xe8
             and base+i+5+struct.unpack_from('<i', text, i+1)[0] == start]
    assert calls == []

    # Explain the regression using only two focused records and current bytes.
    drift = json.loads((HERE / 'drift.json').read_text(encoding="utf-8"))
    packet = ROOT / 'research/work-items/RE-002-node115-demangle-layout-link'
    report = json.loads((packet / 'linked-comparison.json').read_text(encoding="utf-8"))
    linked = (packet / 'linked-code.bin').read_bytes()
    assert report['target_sha256'] == TARGET and sha(linked) == report['linked_sha256']
    live = {w['id']: w for w in rows}
    assert len(drift) == 2
    destinations = []
    for d in drift:
        registered, replayed = d['registered'], d['replayed']
        assert live[d['id']] == registered
        changed = {k for k in registered.keys() | replayed.keys()
                   if registered.get(k) != replayed.get(k)}
        assert changed == {'label'}
        s, e = registered['start'], registered['end']
        no_overlap(rows, s, e, d['id'])
        r, = [r for r in report['records'] if r['id'] == d['id']]
        actual = body(s, e)
        assert sha(actual) == registered['target_body_sha256'] == r['sha256']
        assert linked[r['offset']:r['offset']+r['length']] == actual
        ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(actual, s))
        call, = [i for i in ins if i.address == s+94]
        assert call.mnemonic == 'call' and call.size == 5
        destination = s+99+struct.unpack_from('<i', actual, 95)[0]
        assert destination == r['binding'][1]
        assert r['references'][1]['choices'] == [destination]
        destinations.append(destination)
        for changed_byte in (0, 95, len(actual)-1):
            mutant = bytearray(actual); mutant[changed_byte] ^= 1
            rejected(lambda: check_hash(bytes(mutant), r['sha256']))
    assert destinations == [0x5c4a18b, 0x5c4ae5f]
    assert destinations[0] != destinations[1]
    print(json.dumps({'target': TARGET, 'recovered_fdes': 1, 'recovered_bytes': 22,
                      'initializer_va': hex(start), 'instruction_count': 6,
                      'writes': [[0,16,0],[16,8,8],[24,16,0]],
                      'return': 'input rdi in rax', 'direct_e8_candidates': calls,
                      'byte_mutations_rejected': 28, 'demangler_call_targets': list(map(hex,destinations)),
                      'regression': 'retained failure: two inconsistent labels; no waiver',
                      'full_scope_gate_changes': 0}, indent=2))

def assert_identity(data):
    assert sha(data) == TARGET

def check_hash(data, expected):
    assert sha(data) == expected

if __name__ == '__main__':
    main()
