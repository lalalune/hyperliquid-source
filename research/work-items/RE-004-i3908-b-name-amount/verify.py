"""Static-only target observation and independent callback-projection comparison."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import sections, eh_frame_records
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x54e5da0, 0x54e5f87
BINARY = ROOT / 'work/assets-b-ticks/release/assets-name-amount'

def digest(data):
    return hashlib.sha256(data).hexdigest()

def read(data, va, n):
    if n < 0:
        raise ValueError('negative length')
    for s in sections(data):
        if s['address'] <= va and va + n <= s['address'] + s['size']:
            off = s['offset'] + va - s['address']
            return data[off:off+n]
    raise ValueError('unmapped range')

def validate_body(body, expected):
    if len(body) != END - START or digest(body) != expected:
        raise ValueError('target body corruption or truncation')
    ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(body, START))
    if sum(i.size for i in ins) != len(body):
        raise ValueError('incomplete instruction decode')
    return [{'va': hex(i.address), 'bytes': i.bytes.hex(), 'mnemonic': i.mnemonic,
             'operands': i.op_str} for i in ins]

def collect():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    if digest(data) != SHA:
        raise ValueError('wrong target')
    _, fdes = eh_frame_records(data)
    if not any(f['start'] == START and f['end'] == END for f in fdes):
        raise ValueError('FDE extent changed')
    body = read(data, START, END - START)
    sec = {s['name']: s for s in sections(data)}
    dyn = sec['.rela.dyn']
    relocations = {a: value for a, kind, value in struct.iter_unpack('<QQq', data[dyn['offset']:dyn['offset']+dyn['size']]) if kind == 8}
    if relocations[0x64e5050] != 0x421b2e0 or relocations[0x64df4a0] != 0x635de30:
        raise ValueError('changed target helper binding')
    compiled = (HERE / 'body.bin').read_bytes()
    return dict(target_sha256=SHA, start=hex(START), end=hex(END),
                target_body_sha256=digest(body), source_body_sha256=digest(compiled),
                target_length=len(body), source_length=len(compiled),
                comparison_mode='uncredited-independent-callback-projection',
                raw_differences=[i for i, (a,b) in enumerate(zip(body, compiled)) if a != b],
                normalization_masks=[], twin_credit=False, registered=False,
                target_bindings={'resolver': {'got': '0x64e5050', 'callee': '0x421b2e0'},
                                 'deallocate': {'got': '0x64df4a0', 'callee': '0x635de30'},
                                 'compare': {'got': '0x64df9f8', 'symbol': 'bcmp'},
                                 'unwind': {'direct': '0x63f0a50'}},
                instructions=validate_body(body, digest(body)),
                limitations=['Resolver callback has no physical metadata projection.',
                            'No callee, unwind, data, or whole-component equivalence credit.'])

def build(save):
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked',
                    '--manifest-path', str(HERE / 'Cargo.toml'), '--target-dir',
                    str(ROOT / 'work/assets-b-ticks')], check=True, cwd=ROOT)
    symbols = subprocess.check_output(['nm', '-S', str(BINARY)], text=True)
    rows = [r.split() for r in symbols.splitlines() if 'merge_named_amounts' in r]
    if len(rows) != 1:
        raise ValueError('expected one compiled merge function')
    address, size = (int(v,16) for v in rows[0][:2])
    body = read(BINARY.read_bytes(), address, size)
    if save:
        (HERE / 'body.bin').write_bytes(body)
    elif body != (HERE / 'body.bin').read_bytes():
        raise ValueError('rebuild bytes differ')
    print('independent linked body:', size, 'bytes', digest(body))

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    if args.rebuild or args.record:
        build(args.record)
    observed = collect()
    if args.record:
        (HERE / 'records.json').write_text(json.dumps(observed, indent=2) + '\n')
    elif observed != json.loads((HERE / 'records.json').read_text()):
        raise ValueError('static evidence differs')
    print('target', SHA, 'FDE', hex(START), hex(END))
    print('target/source extents:', observed['target_length'], observed['source_length'])
    print('uncredited; no registry or gate change')
